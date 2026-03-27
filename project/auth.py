from flask import Flask, Blueprint, current_app, render_template, redirect, url_for, request, flash

from werkzeug.security import generate_password_hash, check_password_hash

from flask_security import login_required
from flask_security.utils import login_user, logout_user

from .models import User

from . import db, user_datastore

auth = Blueprint('auth', __name__, url_prefix='/security/')

@auth.route('/login')
def login():
    return render_template('/security/login.html')

@auth.route('/login', methods=['POST'])
def login_post():
    try:
        #raise Exception("Error de prueba en login")
        email = request.form.get('email')
        password = request.form.get('password')
        remember = True if request.form.get('remember') else False

        #Consultamos si existe un usuario con ese email
        user = User.query.filter_by(email=email).first()

        if not user or not check_password_hash(user.password, password):
            current_app.logger.warning(f"Intento de login fallido: {email}")
            flash('El correo o la contraseña son incorrectos.')
            return redirect(url_for('auth.login'))
        
        #Logueamos al usuario
        login_user(user, remember=remember)

        current_app.logger.info(f"Login exitoso: {user.email}")

        return redirect(url_for('main.profile'))
    except Exception as e:
        current_app.logger.error(f"Error en login: {str(e)}")
        flash("Ocurrió un error inesperado.")
        return redirect(url_for('auth.login'))

@auth.route('/register')
def register():
    return render_template('/security/register.html')

@auth.route('/register', methods=['POST'])
def register_post():
    try:
        email = request.form.get('email')
        name = request.form.get('name')
        password = request.form.get('password')

        #Consultamos si existe un usuario con ese email
        user = User.query.filter_by(email=email).first()

        if user:
            flash('Ese correo electrónico ya existe')
            return redirect(url_for('auth.register'))
        
        user_datastore.create_user(name=name, email=email,
        password=generate_password_hash(password, method='pbkdf2:sha256'))

        db.session.commit()
        current_app.logger.info(f"Nuevo usuario registrado: {email}")

        return redirect(url_for('auth.login'))
    except Exception as e:
        current_app.logger.error(f"Error en registro: {str(e)}")
        flash("Error al registrar usuario.")
        return redirect(url_for('auth.register'))

@auth.route('/logout')
@login_required #Autenticación
def logout():
    #Cerramos la sesion
    logout_user()
    return redirect(url_for('main.index'))

