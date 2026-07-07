from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, login_user, logout_user, login_required, current_user, UserMixin
import os
from datetime import datetime, timedelta
import base64
import json
import cv2
import numpy as np
from PIL import Image
import io
import face_recognition
import re
import uuid

# ==================== CONFIGURATION ====================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, 'instance')
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads')

os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)

DATABASE_PATH = os.path.join(INSTANCE_DIR, 'mfa_database.db')

app = Flask(__name__)
app.config['SECRET_KEY'] = 'votre_cle_secrete_tres_securisee_ici'
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DATABASE_PATH}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = UPLOAD_DIR
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
app.config['MAX_LOGIN_ATTEMPTS'] = 5
app.config['LOCKOUT_TIME'] = 15
app.config['FACE_TOLERANCE'] = 0.6
app.config['LOGIN_TIMEOUT'] = 5  # minutes

print(f"📁 Base de données : {DATABASE_PATH}")

# ==================== INITIALISATION ====================
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'


# ==================== MODÈLES ====================
class User(db.Model, UserMixin):
    __tablename__ = 'user'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    face_encoding = db.Column(db.Text, nullable=True)
    face_photo_path = db.Column(db.String(256), nullable=True)
    is_admin = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    logs = db.relationship('LoginLog', backref='user', lazy='dynamic')

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

    def set_face_encoding(self, encoding):
        if encoding is not None:
            self.face_encoding = json.dumps(encoding.tolist())
        else:
            self.face_encoding = None

    def get_face_encoding(self):
        if self.face_encoding:
            return np.array(json.loads(self.face_encoding))
        return None

    def is_locked(self):
        if self.locked_until and datetime.utcnow() < self.locked_until:
            return True
        return False

    def get_lock_remaining(self):
        if self.locked_until and datetime.utcnow() < self.locked_until:
            return (self.locked_until - datetime.utcnow()).seconds // 60
        return 0

    def reset_attempts(self):
        self.login_attempts = 0
        self.locked_until = None

    def increment_attempts(self):
        self.login_attempts += 1
        if self.login_attempts >= app.config['MAX_LOGIN_ATTEMPTS']:
            self.locked_until = datetime.utcnow() + timedelta(minutes=app.config['LOCKOUT_TIME'])
            return True
        return False

    def __repr__(self):
        return f"<User {self.username}>"


class LoginLog(db.Model):
    __tablename__ = 'login_log'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='SET NULL'), nullable=True)
    username_attempted = db.Column(db.String(80), nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    success = db.Column(db.Boolean, default=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)
    failure_reason = db.Column(db.String(100), nullable=True)
    auth_stage = db.Column(db.String(50), default='login')


class FailedAttempt(db.Model):
    __tablename__ = 'failed_attempt'

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    username = db.Column(db.String(80), nullable=True)


# ✅ NOUVEAU MODÈLE : Stockage temporaire pour l'authentification
class PendingLogin(db.Model):
    __tablename__ = 'pending_login'

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(36), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    username = db.Column(db.String(80), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_used = db.Column(db.Boolean, default=False)

    def __init__(self, user_id, username):
        self.token = str(uuid.uuid4())
        self.user_id = user_id
        self.username = username
        self.expires_at = datetime.utcnow() + timedelta(minutes=app.config['LOGIN_TIMEOUT'])

    def is_valid(self):
        return not self.is_used and datetime.utcnow() < self.expires_at

    def __repr__(self):
        return f"<PendingLogin {self.username} - {self.token[:8]}>"


@login_manager.user_loader
def load_user(user_id):
    try:
        return User.query.get(int(user_id))
    except (ValueError, TypeError):
        return None


# ==================== FONCTIONS ====================
def encode_face_from_image(image_data):
    try:
        if isinstance(image_data, str):
            if ',' in image_data:
                image_data = base64.b64decode(image_data.split(',')[1])
            else:
                image_data = base64.b64decode(image_data)
            image = Image.open(io.BytesIO(image_data))
        elif isinstance(image_data, np.ndarray):
            image = Image.fromarray(image_data)
        elif isinstance(image_data, bytes):
            image = Image.open(io.BytesIO(image_data))
        else:
            image = image_data

        if image.mode != 'RGB':
            image = image.convert('RGB')

        face_encodings = face_recognition.face_encodings(np.array(image))

        if len(face_encodings) == 0:
            return None, "Aucun visage détecté dans l'image"
        if len(face_encodings) > 1:
            return None, f"Plusieurs visages détectés ({len(face_encodings)} visages)"

        return face_encodings[0], None
    except Exception as e:
        return None, f"Erreur de traitement : {str(e)}"


def verify_face(known_encoding, unknown_encoding, tolerance=None):
    if known_encoding is None or unknown_encoding is None:
        return False

    if tolerance is None:
        tolerance = app.config['FACE_TOLERANCE']

    distance = face_recognition.face_distance([known_encoding], unknown_encoding)[0]
    return distance <= tolerance


def validate_password(password):
    if len(password) < 8:
        return False, "8 caractères minimum"
    if not re.search(r'[A-Z]', password):
        return False, "Une majuscule requise"
    if not re.search(r'[a-z]', password):
        return False, "Une minuscule requise"
    if not re.search(r'\d', password):
        return False, "Un chiffre requis"
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Un caractère spécial requis"
    return True, "OK"


def get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0]
    return request.remote_addr or '0.0.0.0'


# ==================== ROUTES ====================
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('base.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        face_data = request.form.get('face_data')
        photo_data = request.form.get('photo_data')
        consent = request.form.get('consent')

        if not username or not email or not password:
            flash('Tous les champs sont requis', 'danger')
            return render_template('register.html')

        if password != confirm_password:
            flash('Les mots de passe ne correspondent pas', 'danger')
            return render_template('register.html')

        is_valid, message = validate_password(password)
        if not is_valid:
            flash(f'Mot de passe faible : {message}', 'danger')
            return render_template('register.html')

        if not consent:
            flash('Consentement requis pour les données biométriques', 'danger')
            return render_template('register.html')

        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()

        if existing_user:
            flash('Nom d\'utilisateur ou email déjà utilisé', 'danger')
            return render_template('register.html')

        face_encoding = None
        face_path = None

        if face_data:
            encoding, error = encode_face_from_image(face_data)
            if encoding is None:
                flash(f'Erreur faciale : {error}', 'danger')
                return render_template('register.html')
            face_encoding = encoding

        if photo_data:
            try:
                if 'base64,' in photo_data:
                    photo_data = photo_data.split('base64,')[1]
                elif ',' in photo_data:
                    photo_data = photo_data.split(',')[1]

                photo_bytes = base64.b64decode(photo_data)
                filename = f"{username}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jpg"
                filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)

                with open(filepath, 'wb') as f:
                    f.write(photo_bytes)
                face_path = filepath
            except Exception as e:
                flash(f'Erreur sauvegarde de la photo : {str(e)}', 'danger')
                return render_template('register.html')

        try:
            new_user = User(username=username, email=email)
            new_user.set_password(password)
            if face_encoding is not None:
                new_user.set_face_encoding(face_encoding)
            new_user.face_photo_path = face_path

            db.session.add(new_user)
            db.session.commit()

            flash('Inscription réussie ! Connectez-vous.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.session.rollback()
            flash(f'Erreur lors de l\'inscription : {str(e)}', 'danger')
            return render_template('register.html')

    return render_template('register.html')


# ✅ ROUTE LOGIN AVEC TOKEN EN BASE DE DONNÉES
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    # ✅ Nettoyer les anciens tokens expirés
    expired_tokens = PendingLogin.query.filter(
        (PendingLogin.expires_at < datetime.utcnow()) | (PendingLogin.is_used == True)
    ).all()
    for token in expired_tokens:
        db.session.delete(token)
    db.session.commit()

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        face_data = request.form.get('face_data')
        auth_stage = request.form.get('auth_stage', 'login')
        token = request.form.get('token')

        ip_address = get_client_ip()
        user_agent = request.headers.get('User-Agent', '')

        # ✅ ÉTAPE 1 : Vérification du mot de passe
        if auth_stage == 'login':
            if not username or not password:
                flash('Tous les champs sont requis', 'danger')
                return render_template('login.html')

            user = User.query.filter_by(username=username).first()

            if not user or not user.check_password(password):
                log = LoginLog(
                    username_attempted=username,
                    success=False,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    failure_reason='Mot de passe incorrect',
                    auth_stage='login'
                )
                db.session.add(log)
                db.session.commit()
                flash('Identifiants incorrects', 'danger')
                return render_template('login.html')

            if user.is_locked():
                remaining = user.get_lock_remaining()
                flash(f'Compte verrouillé pour {remaining} minutes', 'danger')
                return render_template('login.html')

            if user.get_face_encoding() is None:
                flash('Aucune donnée faciale enregistrée.', 'warning')
                login_user(user)
                user.reset_attempts()
                db.session.commit()
                return redirect(url_for('dashboard'))

            user.reset_attempts()
            db.session.commit()

            # ✅ CRÉER UN TOKEN EN BASE DE DONNÉES
            pending = PendingLogin(user.id, user.username)
            db.session.add(pending)
            db.session.commit()

            print(f"✅ Token créé : {pending.token[:8]} pour {user.username}")

            return render_template('login.html', show_face=True, username=user.username, token=pending.token)

        # ✅ ÉTAPE 2 : Vérification faciale
        elif auth_stage == 'face_verification':
            if not token:
                flash('Token manquant, veuillez recommencer', 'danger')
                return redirect(url_for('login'))

            # ✅ RECHERCHER LE TOKEN EN BASE DE DONNÉES
            pending = PendingLogin.query.filter_by(token=token).first()

            if not pending:
                flash('Session invalide, veuillez recommencer', 'danger')
                return redirect(url_for('login'))

            if not pending.is_valid():
                db.session.delete(pending)
                db.session.commit()
                flash('Session expirée, veuillez recommencer', 'danger')
                return redirect(url_for('login'))

            user = User.query.get(pending.user_id)
            if not user:
                flash('Utilisateur non trouvé', 'danger')
                return redirect(url_for('login'))

            if not face_data:
                flash('Aucune donnée faciale reçue', 'danger')
                return render_template('login.html', show_face=True, username=user.username, token=token)

            # Vérifier le visage
            unknown_encoding, error = encode_face_from_image(face_data)
            if unknown_encoding is None:
                log = LoginLog(
                    user_id=user.id,
                    username_attempted=user.username,
                    success=False,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    failure_reason=error,
                    auth_stage='face_verification'
                )
                db.session.add(log)
                pending.is_used = True
                db.session.commit()

                flash(f'Erreur : {error}', 'danger')
                return render_template('login.html', show_face=True, username=user.username, token=token)

            known_encoding = user.get_face_encoding()
            is_verified = verify_face(known_encoding, unknown_encoding)

            if is_verified:
                user.last_login = datetime.utcnow()
                log = LoginLog(
                    user_id=user.id,
                    username_attempted=user.username,
                    success=True,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    auth_stage='face_verification'
                )
                db.session.add(log)

                # ✅ MARQUER LE TOKEN COMME UTILISÉ
                pending.is_used = True
                db.session.commit()

                login_user(user)
                flash('Authentification réussie !', 'success')
                return redirect(url_for('dashboard'))
            else:
                locked = user.increment_attempts()
                log = LoginLog(
                    user_id=user.id,
                    username_attempted=user.username,
                    success=False,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    failure_reason='Visage non reconnu',
                    auth_stage='face_verification'
                )
                db.session.add(log)
                db.session.commit()

                if locked:
                    flash(f'Compte verrouillé pour {app.config["LOCKOUT_TIME"]} minutes', 'danger')
                    return redirect(url_for('login'))
                else:
                    remaining = app.config['MAX_LOGIN_ATTEMPTS'] - user.login_attempts
                    flash(f'Visage non reconnu. {remaining} tentatives restantes.', 'danger')
                    return render_template('login.html', show_face=True, username=user.username, token=token)

    return render_template('login.html', show_face=False)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Vous avez été déconnecté.', 'info')
    return redirect(url_for('index'))


@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user)


@app.route('/admin/logs')
@login_required
def admin_logs():
    if not current_user.is_admin:
        flash('Accès réservé aux administrateurs', 'danger')
        return redirect(url_for('dashboard'))

    page = request.args.get('page', 1, type=int)
    per_page = 50

    logs = LoginLog.query.order_by(LoginLog.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    total_logs = LoginLog.query.count()
    successful_logs = LoginLog.query.filter_by(success=True).count()
    failed_logs = LoginLog.query.filter_by(success=False).count()

    return render_template('admin_logs.html',
                           logs=logs,
                           total_logs=total_logs,
                           successful_logs=successful_logs,
                           failed_logs=failed_logs)


@app.route('/admin/users')
@login_required
def admin_users():
    if not current_user.is_admin:
        flash('Accès réservé aux administrateurs', 'danger')
        return redirect(url_for('dashboard'))

    users = User.query.all()
    return render_template('admin_users.html', users=users)


@app.route('/admin/delete-user/<int:user_id>', methods=['POST'])
@login_required
def delete_user(user_id):
    if not current_user.is_admin:
        flash('Accès réservé aux administrateurs', 'danger')
        return redirect(url_for('dashboard'))

    user = User.query.get(user_id)
    if not user:
        flash('Utilisateur non trouvé', 'danger')
        return redirect(url_for('admin_users'))

    if user.id == current_user.id:
        flash('Vous ne pouvez pas supprimer votre propre compte', 'danger')
        return redirect(url_for('admin_users'))

    try:
        if user.face_photo_path and os.path.exists(user.face_photo_path):
            os.remove(user.face_photo_path)

        db.session.delete(user)
        db.session.commit()
        flash(f'Utilisateur {user.username} supprimé avec succès', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'Erreur lors de la suppression : {str(e)}', 'danger')

    return redirect(url_for('admin_users'))


@app.route('/api/verify-face', methods=['POST'])
def api_verify_face():
    try:
        data = request.json
        if not data:
            return jsonify({'success': False, 'error': 'Données JSON invalides'}), 400

        face_data = data.get('face_data')
        username = data.get('username')

        if not face_data:
            return jsonify({'success': False, 'error': 'Données faciales manquantes'}), 400

        if not username:
            return jsonify({'success': False, 'error': 'Nom d\'utilisateur manquant'}), 400

        user = User.query.filter_by(username=username).first()
        if not user:
            return jsonify({'success': False, 'error': 'Utilisateur non trouvé'}), 404

        unknown_encoding, error = encode_face_from_image(face_data)
        if unknown_encoding is None:
            return jsonify({'success': False, 'error': error}), 400

        known_encoding = user.get_face_encoding()
        if known_encoding is None:
            return jsonify({'success': False, 'error': 'Utilisateur sans encodage facial'}), 400

        is_verified = verify_face(known_encoding, unknown_encoding)
        return jsonify({
            'success': True,
            'verified': is_verified,
            'message': 'Visage reconnu' if is_verified else 'Visage non reconnu'
        })
    except Exception as e:
        return jsonify({'success': False, 'error': f'Erreur serveur : {str(e)}'}), 500


# ==================== CRÉATION DES TABLES ====================
with app.app_context():
    try:
        db.create_all()
        print("✅ Tables créées avec succès !")

        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(
                username='admin',
                email='admin@example.com',
                is_admin=True
            )
            admin.set_password('Admin123!')
            db.session.add(admin)
            db.session.commit()
            print("=" * 50)
            print("✅ Compte admin créé !")
            print("👤 Nom: admin")
            print("🔑 Mot de passe: Admin123!")
            print("=" * 50)
        else:
            print(f"✅ Admin existe déjà: {admin.username}")

    except Exception as e:
        print(f"❌ Erreur lors de la création des tables : {e}")

if __name__ == '__main__':
    print("=" * 50)
    print("🔐 MFA - Authentification Multifactorielle")
    print("=" * 50)
    print(f"📍 http://localhost:5000")
    print("👤 Admin: admin")
    print("🔑 Mot de passe: Admin123!")
    print("=" * 50)
    app.run(debug=True, host='0.0.0.0', port=5000)