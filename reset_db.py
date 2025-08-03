#!/usr/bin/env python3
import sqlite3
import os

def reset_database():
    """Recrée complètement la base de données"""
    # Supprimer l'ancienne base
    if os.path.exists('app.db'):
        os.remove('app.db')
        print("Ancienne base supprimée")
    
    # Importer et réexécuter l'initialisation
    from app import init_db
    init_db()
    print("Base de données réinitialisée avec succès !")
    print("Vous pouvez maintenant retester les vulnérabilités.")

if __name__ == "__main__":
    reset_database()
