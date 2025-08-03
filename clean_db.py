#!/usr/bin/env python3
import sqlite3

def clean_malicious_comments():
    """Supprime les commentaires contenant des scripts malveillants"""
    conn = sqlite3.connect('app.db')
    cursor = conn.cursor()
    
    # Patterns XSS à supprimer
    patterns = ['<script', 'alert(', 'onerror=', 'onload=', 'javascript:', '<svg', '<img']
    
    for pattern in patterns:
        cursor.execute("DELETE FROM comments WHERE content LIKE ?", (f'%{pattern}%',))
        cursor.execute("DELETE FROM comments WHERE author LIKE ?", (f'%{pattern}%',))
    
    # Afficher les commentaires restants
    cursor.execute("SELECT id, author, content FROM comments")
    remaining = cursor.fetchall()
    
    print(f"Commentaires supprimés. Commentaires restants : {len(remaining)}")
    for comment in remaining:
        print(f"ID: {comment[0]}, Auteur: {comment[1]}, Contenu: {comment[2][:50]}...")
    
    conn.commit()
    conn.close()
    print("Nettoyage terminé !")

if __name__ == "__main__":
    clean_malicious_comments()
