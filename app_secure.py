from flask import Flask, render_template, request, redirect, url_for, session, flash, escape
import sqlite3
import hashlib
import time
import logging
from datetime import datetime, timedelta
import os
import re
import bleach

app = Flask(__name__)
app.secret_key = 'votre_cle_secrete_tres_securisee'

# Configuration sécurisée
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = False  # True en HTTPS seulement
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Configuration de logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Variables pour protection force brute
failed_attempts = {}
blocked_ips = {}

def init_db():
    """Initialise la base de données"""
    conn = sqlite3.connect('app_secure.db')
    c = conn.cursor()
    
    # Tables identiques mais avec base séparée
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        email TEXT
    )''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        author TEXT NOT NULL
    )''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        article_id INTEGER,
        author TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (article_id) REFERENCES articles (id)
    )''')
    
    # Insérer données d'exemple
    c.execute("INSERT OR IGNORE INTO users (username, password, email) VALUES (?, ?, ?)",
              ('admin', hashlib.sha256('admin123'.encode()).hexdigest(), 'admin@example.com'))
    c.execute("INSERT OR IGNORE INTO users (username, password, email) VALUES (?, ?, ?)",
              ('user1', hashlib.sha256('password'.encode()).hexdigest(), 'user1@example.com'))
    
    c.execute("INSERT OR IGNORE INTO articles (title, content, author) VALUES (?, ?, ?)",
              ('Article Sécurisé 1', 'Contenu de l\'article sécurisé 1', 'admin'))
    c.execute("INSERT OR IGNORE INTO articles (title, content, author) VALUES (?, ?, ?)",
              ('Article Sécurisé 2', 'Contenu de l\'article sécurisé 2', 'user1'))
    
    conn.commit()
    conn.close()

def sanitize_input(text):
    """Nettoie les inputs utilisateur contre XSS"""
    if not text:
        return text
    
    # Utilise bleach pour nettoyer HTML
    allowed_tags = ['b', 'i', 'u', 'em', 'strong', 'p', 'br']
    cleaned = bleach.clean(text, tags=allowed_tags, strip=True)
    return cleaned

def validate_user_id(user_id):
    """Valide l'ID utilisateur pour éviter injection SQL"""
    if not user_id:
        return False
    
    # Accepte seulement les nombres
    return re.match(r'^\d+$', str(user_id)) is not None

@app.route('/secure')
def index_secure():
    """Version sécurisée de la page d'accueil"""
    conn = sqlite3.connect('app_secure.db')
    c = conn.cursor()
    c.execute("SELECT * FROM articles")
    articles = c.fetchall()
    conn.close()
    
    return render_template('index_secure.html', articles=articles)

@app.route('/secure/login', methods=['GET', 'POST'])
def login_secure():
    """Version sécurisée de la connexion"""
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.environ.get('REMOTE_ADDR', ''))
    
    if is_ip_blocked(client_ip):
        flash('Votre IP est temporairement bloquée.', 'error')
        return render_template('login_secure.html')
    
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', ''))
        password = request.form.get('password', '')
        
        # Validation basique
        if not username or not password:
            flash('Nom d\'utilisateur et mot de passe requis.', 'error')
            return render_template('login_secure.html')
        
        logger.info(f"Tentative de connexion sécurisée - IP: {client_ip}, Username: {username}")
        
        conn = sqlite3.connect('app_secure.db')
        c = conn.cursor()
        
        # VERSION SÉCURISÉE - Requête préparée
        c.execute("SELECT * FROM users WHERE username = ? AND password = ?", 
                  (username, hashlib.sha256(password.encode()).hexdigest()))
        user = c.fetchone()
        
        if user:
            session['user_id'] = user[0]
            session['username'] = user[1]
            flash(f'Bienvenue {escape(username)}!', 'success')
            return redirect(url_for('index_secure'))
        else:
            if add_failed_attempt(client_ip):
                flash('Trop de tentatives. IP bloquée.', 'error')
            else:
                flash('Identifiants incorrects.', 'error')
        
        conn.close()
    
    return render_template('login_secure.html')

@app.route('/secure/user_lookup', methods=['GET', 'POST'])
def user_lookup_secure():
    """Version sécurisée de la recherche utilisateur"""
    if 'username' not in session:
        flash('Accès refusé.', 'error')
        return redirect(url_for('login_secure'))
    
    results = []
    error = None
    
    if request.method == 'POST':
        user_id = request.form.get('user_id', '')
        
        # Validation stricte
        if not validate_user_id(user_id):
            error = "ID utilisateur invalide. Seuls les nombres sont autorisés."
            return render_template('user_lookup_secure.html', results=results, error=error)
        
        logger.info(f"Recherche sécurisée - User: {session['username']}, Query: {user_id}")
        
        conn = sqlite3.connect('app_secure.db')
        c = conn.cursor()
        
        # VERSION SÉCURISÉE - Requête préparée avec validation
        try:
            c.execute("SELECT id, username, email FROM users WHERE id = ?", (int(user_id),))
            results = c.fetchall()
        except (ValueError, sqlite3.Error) as e:
            error = "Erreur lors de la recherche."
            logger.error(f"Erreur recherche sécurisée: {str(e)}")
        
        conn.close()
    
    return render_template('user_lookup_secure.html', results=results, error=error)

# Fonctions utilitaires (identiques)
def is_ip_blocked(ip):
    if ip in blocked_ips:
        if datetime.now() < blocked_ips[ip]:
            return True
        else:
            del blocked_ips[ip]
    return False

def add_failed_attempt(ip):
    if ip not in failed_attempts:
        failed_attempts[ip] = []
    
    cutoff = datetime.now() - timedelta(minutes=15)
    failed_attempts[ip] = [attempt for attempt in failed_attempts[ip] if attempt > cutoff]
    
    failed_attempts[ip].append(datetime.now())
    
    if len(failed_attempts[ip]) >= 5:
        blocked_ips[ip] = datetime.now() + timedelta(minutes=30)
        logger.warning(f"IP {ip} bloquée pour 30 minutes")
        return True
    
    return False

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5001)
