import os
from flask import Flask
from flask_security import Security, SQLAlchemyUserDatastore
from werkzeug.security import generate_password_hash
from flask_sqlalchemy import SQLAlchemy
import logging

#Creamos una instancia de SQLAlchemy
db = SQLAlchemy()

from .models import User, Role
user_datastore = SQLAlchemyUserDatastore(db, User, Role)

def create_app():
    app = Flask(__name__)

    # Configuracion de logs
    logging.basicConfig(
        filename='app.log',
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )

    app.logger.info("La aplicación ha iniciado")

    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    #Generamos la clave aleatoria de sesión Flask para crear una cookie con la inf. de la sesión
    app.config['SECRET_KEY'] = os.urandom(24)
    #Definimos la ruta a la BD: mysql://user:password@localhost/bd'
    app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql://root:root@localhost/flasksecurity'
    # We're using PBKDF2 with salt.
    app.config['SECURITY_PASSWORD_HASH'] = 'pbkdf2_sha512'
    app.config['SECURITY_PASSWORD_SALT'] = 'thisissecretsalt'

    #Conectando los modelos a flask_security usando SQLAlchemyUserDatastore
    security = Security(app, user_datastore)

    #Inicializamos y creamos la BD 
    db.init_app(app) 

    with app.app_context():
        @app.before_request
        def create_all():
            app.before_request_funcs[None].remove
            (create_all)
            db.create_all()

            #Creando los roles de admin y end-user
            user_datastore.find_or_create_role(name='admin' ,
            description='Administrador')
            user_datastore.find_or_create_role(name='end-user' ,
            description='End User')

            #Encriptando contraseña
            encrypted_password = generate_password_hash('password',
            method='pbkdf2:sha256')

            if not user_datastore.find_user(email='juan@example.com'):
                user_datastore.create_user(name='Juan',
                email='juan@example.com', password=encrypted_password)
            if not user_datastore.find_user(email='admin@example.com'):
                user_datastore.create_user(name='Ismael',
                email='admin@example.com', password=encrypted_password)

            db.session.commit()

            #Asignamos roles a los nuevos usuarios
            user_datastore.add_role_to_user(user_datastore.find_user
            (email='juan@example.com'), 'end-user')
            user_datastore.add_role_to_user(user_datastore.find_user
            (email='admin@example.com'), 'admin')
            
            db.session.commit()

    #Creamos un blueprint para las rutas auth
    from .auth import auth as auth_blueprint
    app.register_blueprint(auth_blueprint)
    #Registramos un blueprint para las rutas principales
    from .main import main as main_blueprint
    app.register_blueprint(main_blueprint)

    return app