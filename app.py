from flask import Flask, render_template, request, redirect, url_for, session, flash, make_response
import sqlite3
import hashlib
import time
import logging
from datetime import datetime, timedelta
import os

app = Flask(__name__)
app.secret_key = 'votre_cle_secrete_tres_securisee'

# Configuration de logging pour analyser les tentatives d'attaques
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Variables globales pour la protection contre force brute
failed_attempts = {}
blocked_ips = {}

def init_db():
    """Initialise la base de données avec des tables d'exemple"""
    conn = sqlite3.connect('app.db')
    c = conn.cursor()
    
    # Table des utilisateurs
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        email TEXT
    )''')
    
    # Table des articles
    c.execute('''CREATE TABLE IF NOT EXISTS articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        author TEXT NOT NULL
    )''')
    
    # Table des commentaires
    c.execute('''CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        article_id INTEGER,
        author TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (article_id) REFERENCES articles (id)
    )''')
    
    # Insérer des données d'exemple
    c.execute("INSERT OR IGNORE INTO users (username, password, email) VALUES (?, ?, ?)",
              ('admin', hashlib.md5('admin123'.encode()).hexdigest(), 'admin@example.com'))
    c.execute("INSERT OR IGNORE INTO users (username, password, email) VALUES (?, ?, ?)",
              ('user1', hashlib.md5('password'.encode()).hexdigest(), 'user1@example.com'))
    
    c.execute("INSERT OR IGNORE INTO articles (title, content, author) VALUES (?, ?, ?)",
              ('Article 1', 'Contenu de l\'article 1', 'admin'))
    c.execute("INSERT OR IGNORE INTO articles (title, content, author) VALUES (?, ?, ?)",
              ('Article 2', 'Contenu de l\'article 2', 'user1'))
    
    conn.commit()
    conn.close()

def is_ip_blocked(ip):
    """Vérifie si une IP est bloquée"""
    if ip in blocked_ips:
        if datetime.now() < blocked_ips[ip]:
            return True
        else:
            del blocked_ips[ip]
    return False

def add_failed_attempt(ip):
    """Ajoute une tentative échouée pour une IP"""
    if ip not in failed_attempts:
        failed_attempts[ip] = []
    
    # Nettoyer les tentatives anciennes (plus de 15 minutes)
    cutoff = datetime.now() - timedelta(minutes=15)
    failed_attempts[ip] = [attempt for attempt in failed_attempts[ip] if attempt > cutoff]
    
    # Ajouter la nouvelle tentative
    failed_attempts[ip].append(datetime.now())
    
    # Bloquer si plus de 5 tentatives en 15 minutes
    if len(failed_attempts[ip]) >= 5:
        blocked_ips[ip] = datetime.now() + timedelta(minutes=30)
        logger.warning(f"IP {ip} bloquée pour 30 minutes après 5 tentatives échouées")
        return True
    
    return False

@app.route('/')
def index():
    """Page d'accueil avec liste des articles"""
    conn = sqlite3.connect('app.db')
    c = conn.cursor()
    c.execute("SELECT * FROM articles")
    articles = c.fetchall()
    conn.close()
    
    return render_template('index.html', articles=articles)

# ========== PARTIE I : INJECTION XSS ==========

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Page de connexion - VULNÉRABLE aux injections XSS"""
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', ''))
    
    if is_ip_blocked(client_ip):
        flash('Votre IP est temporairement bloquée en raison de trop nombreuses tentatives de connexion.', 'error')
        return render_template('login.html')
    
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # Log de la tentative de connexion
        logger.info(f"Tentative de connexion - IP: {client_ip}, Username: {username}")
        
        conn = sqlite3.connect('app.db')
        c = conn.cursor()
        
        # VERSION VULNÉRABLE - Injection SQL possible
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{hashlib.md5(password.encode()).hexdigest()}'"
        
        try:
            c.execute(query)
            user = c.fetchone()
            
            if user:
                session['user_id'] = user[0]
                session['username'] = user[1]
                flash(f'Bienvenue {username}!', 'success')
                return redirect(url_for('index'))
            else:
                # Ajouter tentative échouée
                if add_failed_attempt(client_ip):
                    flash('Trop de tentatives échouées. IP bloquée.', 'error')
                else:
                    flash('Nom d\'utilisateur ou mot de passe incorrect.', 'error')
                
        except sqlite3.Error as e:
            flash(f'Erreur de base de données: {str(e)}', 'error')
            logger.error(f"Erreur SQL - IP: {client_ip}, Query: {query}, Error: {str(e)}")
        
        conn.close()
    
    return render_template('login.html')

@app.route('/article/<int:article_id>')
def article_detail(article_id):
    """Page de détail d'un article avec commentaires - VULNÉRABLE XSS"""
    conn = sqlite3.connect('app.db')
    c = conn.cursor()
    
    c.execute("SELECT * FROM articles WHERE id = ?", (article_id,))
    article = c.fetchone()
    
    if not article:
        flash('Article non trouvé.', 'error')
        return redirect(url_for('index'))
    
    c.execute("SELECT * FROM comments WHERE article_id = ? ORDER BY created_at DESC", (article_id,))
    comments = c.fetchall()
    
    conn.close()
    
    return render_template('article_detail.html', article=article, comments=comments)

@app.route('/add_comment/<int:article_id>', methods=['POST'])
def add_comment(article_id):
    """Ajouter un commentaire - VULNÉRABLE XSS"""
    if 'username' not in session:
        flash('Vous devez être connecté pour commenter.', 'error')
        return redirect(url_for('login'))
    
    author = request.form['author']
    content = request.form['content']
    
    # Log des commentaires pour détecter les tentatives XSS
    logger.info(f"Nouveau commentaire - User: {session['username']}, Author: {author}, Content: {content[:100]}...")
    
    # Détecter les tentatives XSS basiques
    xss_patterns = ['<script', 'javascript:', 'onerror=', 'onload=', 'alert(', 'document.cookie']
    for pattern in xss_patterns:
        if pattern.lower() in content.lower() or pattern.lower() in author.lower():
            logger.warning(f"Tentative XSS détectée - IP: {request.environ.get('REMOTE_ADDR')}, Pattern: {pattern}")
    
    conn = sqlite3.connect('app.db')
    c = conn.cursor()
    c.execute("INSERT INTO comments (article_id, author, content) VALUES (?, ?, ?)",
              (article_id, author, content))
    conn.commit()
    conn.close()
    
    flash('Commentaire ajouté avec succès!', 'success')
    return redirect(url_for('article_detail', article_id=article_id))

@app.route('/search')
def search():
    """Page de recherche - VULNÉRABLE XSS dans l'affichage des résultats"""
    query = request.args.get('q', '')
    
    if query:
        conn = sqlite3.connect('app.db')
        c = conn.cursor()
        # Recherche sécurisée côté serveur
        c.execute("SELECT * FROM articles WHERE title LIKE ? OR content LIKE ?", 
                  (f'%{query}%', f'%{query}%'))
        results = c.fetchall()
        conn.close()
    else:
        results = []
    
    return render_template('search.html', query=query, results=results)

# ========== PARTIE II : INJECTION SQL ==========

@app.route('/admin')
def admin_panel():
    """Panel admin - VULNÉRABLE aux injections SQL"""
    if 'username' not in session:
        flash('Accès refusé. Connexion requise.', 'error')
        return redirect(url_for('login'))
    
    return render_template('admin.html')

@app.route('/user_lookup', methods=['GET', 'POST'])
def user_lookup():
    """Recherche d'utilisateur - VULNÉRABLE injection SQL"""
    if 'username' not in session:
        flash('Accès refusé. Connexion requise.', 'error')
        return redirect(url_for('login'))
    
    results = []
    error = None
    
    if request.method == 'POST':
        user_id = request.form['user_id']
        
        # Log de la requête
        logger.info(f"Recherche utilisateur - User: {session['username']}, Query: {user_id}")
        
        conn = sqlite3.connect('app.db')
        c = conn.cursor()
        
        # VERSION VULNÉRABLE - Injection SQL directe
        query = f"SELECT id, username, email FROM users WHERE id = {user_id}"
        
        try:
            c.execute(query)
            results = c.fetchall()
            
            # Détecter les tentatives d'injection SQL
            sql_patterns = ['union', 'select', 'drop', 'delete', 'update', 'insert', '--', ';']
            for pattern in sql_patterns:
                if pattern.lower() in user_id.lower():
                    logger.warning(f"Tentative injection SQL détectée - IP: {request.environ.get('REMOTE_ADDR')}, Pattern: {pattern}")
        
        except sqlite3.Error as e:
            error = str(e)
            logger.error(f"Erreur injection SQL - User: {session['username']}, Query: {query}, Error: {error}")
        
        conn.close()
    
    return render_template('user_lookup.html', results=results, error=error)

@app.route('/logout')
def logout():
    """Déconnexion"""
    session.clear()
    flash('Vous avez été déconnecté.', 'info')
    return redirect(url_for('index'))

@app.route('/logs')
def view_logs():
    """Affichage des logs pour analyse des attaques"""
    if 'username' not in session or session['username'] != 'admin':
        flash('Accès refusé. Droits administrateur requis.', 'error')
        return redirect(url_for('login'))
    
    # Lire les dernières lignes du log
    try:
        with open('app.log', 'r') as f:
            logs = f.readlines()[-50:]  # 50 dernières lignes
    except FileNotFoundError:
        logs = ['Aucun log disponible']
    
    return render_template('logs.html', logs=logs)

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)