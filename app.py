import os
import sqlite3
import uuid
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, send_from_directory, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'clave_secreta_super_segura_cambiar_en_produccion'

# Configuración de rutas y archivos
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, 'estudiantes.db')
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf'}

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # Límite de 10 MB por archivo

# Crear carpeta de subidas si no existe
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# --- FUNCIONES DE BASE DE DATOS ---
def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Tabla de usuarios (administradores/personal)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    ''')
    
    # Tabla de estudiantes
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            cedula TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            career TEXT NOT NULL,
            semester INTEGER NOT NULL,
            file_name TEXT,
            original_file_name TEXT
        )
    ''')
    
    conn.commit()
    conn.close()


# --- UTILIDADES Y DECORADORES ---
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def save_uploaded_file(file):
    if file and file.filename != '' and allowed_file(file.filename):
        original_name = secure_filename(file.filename)
        ext = original_name.rsplit('.', 1)[1].lower()
        unique_name = f"{uuid.uuid4().hex}.{ext}"
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_name))
        return unique_name, original_name
    return None, None


def delete_physical_file(filename):
    if filename:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if os.path.exists(file_path):
            os.remove(file_path)


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Por favor, inicia sesión para acceder a esta página.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


# --- RUTAS DE AUTENTICACIÓN ---
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        full_name = request.form.get('full_name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if not full_name or not email or not password:
            flash('Todos los campos son obligatorios.', 'danger')
            return render_template('register.html')

        conn = get_db_connection()
        try:
            password_hash = generate_password_hash(password)
            conn.execute(
                'INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)',
                (full_name, email, password_hash)
            )
            conn.commit()
            flash('Cuenta creada con éxito. Ahora puedes iniciar sesión.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('El correo electrónico ya está registrado.', 'danger')
        finally:
            conn.close()

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        conn.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['user_name'] = user['full_name']
            flash(f"Bienvenido, {user['full_name']}.", 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Correo o contraseña incorrectos.', 'danger')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Has cerrado sesión correctamente.', 'info')
    return redirect(url_for('login'))


# --- RUTAS DE GESTIÓN DE ESTUDIANTES ---
@app.route('/dashboard')
@login_required
def dashboard():
    search_query = request.args.get('q', '').strip()
    conn = get_db_connection()

    if search_query:
        like_pattern = f"%{search_query}%"
        students = conn.execute('''
            SELECT * FROM students
            WHERE first_name LIKE ?
               OR last_name LIKE ?
               OR (first_name || ' ' || last_name) LIKE ?
               OR cedula LIKE ?
               OR email LIKE ?
            ORDER BY id DESC
        ''', (like_pattern, like_pattern, like_pattern, like_pattern, like_pattern)).fetchall()
    else:
        students = conn.execute('SELECT * FROM students ORDER BY id DESC').fetchall()

    conn.close()
    return render_template('dashboard.html', students=students, search_query=search_query)


@app.route('/students/new', methods=['GET', 'POST'])
@login_required
def create_student():
    if request.method == 'POST':
        first_name = request.form.get('first_name', '').strip()
        last_name = request.form.get('last_name', '').strip()
        cedula = request.form.get('cedula', '').strip()
        email = request.form.get('email', '').strip().lower()
        career = request.form.get('career', '').strip()
        semester = request.form.get('semester', '').strip()
        file = request.files.get('document')

        if not all([first_name, last_name, cedula, email, career, semester]):
            flash('Por favor completa todos los campos obligatorios.', 'danger')
            return render_template('student_form.html', student=None, action='Crear')

        if file and file.filename != '' and not allowed_file(file.filename):
            flash('Formato de archivo no permitido. Usa PNG, JPG, GIF o PDF.', 'danger')
            return render_template('student_form.html', student=None, action='Crear')

        unique_name, original_name = save_uploaded_file(file)

        conn = get_db_connection()
        try:
            conn.execute('''
                INSERT INTO students (first_name, last_name, cedula, email, career, semester, file_name, original_file_name)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (first_name, last_name, cedula, email, career, int(semester), unique_name, original_name))
            conn.commit()
            flash('Estudiante registrado exitosamente.', 'success')
            return redirect(url_for('dashboard'))
        except sqlite3.IntegrityError:
            delete_physical_file(unique_name)
            flash('Ya existe un estudiante registrado con esa cédula.', 'danger')
        finally:
            conn.close()

    return render_template('student_form.html', student=None, action='Crear')


@app.route('/students/<int:student_id>')
@login_required
def view_student(student_id):
    conn = get_db_connection()
    student = conn.execute('SELECT * FROM students WHERE id = ?', (student_id,)).fetchone()
    conn.close()

    if not student:
        abort(404)

    is_pdf = False
    if student['file_name'] and student['file_name'].lower().endswith('.pdf'):
        is_pdf = True

    return render_template('student_detail.html', student=student, is_pdf=is_pdf)


@app.route('/students/<int:student_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_student(student_id):
    conn = get_db_connection()
    student = conn.execute('SELECT * FROM students WHERE id = ?', (student_id,)).fetchone()

    if not student:
        conn.close()
        abort(404)

    if request.method == 'POST':
        first_name = request.form.get('first_name', '').strip()
        last_name = request.form.get('last_name', '').strip()
        cedula = request.form.get('cedula', '').strip()
        email = request.form.get('email', '').strip().lower()
        career = request.form.get('career', '').strip()
        semester = request.form.get('semester', '').strip()
        file = request.files.get('document')

        if not all([first_name, last_name, cedula, email, career, semester]):
            flash('Todos los campos son obligatorios.', 'danger')
            conn.close()
            return render_template('student_form.html', student=student, action='Editar')

        file_name = student['file_name']
        original_file_name = student['original_file_name']

        # Si el usuario subió un archivo nuevo, reemplazar el anterior
        if file and file.filename != '':
            if not allowed_file(file.filename):
                flash('Formato no válido. Usa PNG, JPG, GIF o PDF.', 'danger')
                conn.close()
                return render_template('student_form.html', student=student, action='Editar')

            new_unique, new_original = save_uploaded_file(file)
            if new_unique:
                delete_physical_file(file_name)
                file_name = new_unique
                original_file_name = new_original

        try:
            conn.execute('''
                UPDATE students
                SET first_name = ?, last_name = ?, cedula = ?, email = ?,
                    career = ?, semester = ?, file_name = ?, original_file_name = ?
                WHERE id = ?
            ''', (first_name, last_name, cedula, email, career, int(semester), file_name, original_file_name, student_id))
            conn.commit()
            flash('Datos del estudiante actualizados.', 'success')
            return redirect(url_for('view_student', student_id=student_id))
        except sqlite3.IntegrityError:
            flash('Esa cédula ya pertenece a otro estudiante.', 'danger')
        finally:
            conn.close()

    conn.close()
    return render_template('student_form.html', student=student, action='Editar')


@app.route('/students/<int:student_id>/delete', methods=['POST'])
@login_required
def delete_student(student_id):
    conn = get_db_connection()
    student = conn.execute('SELECT * FROM students WHERE id = ?', (student_id,)).fetchone()

    if student:
        delete_physical_file(student['file_name'])
        conn.execute('DELETE FROM students WHERE id = ?', (student_id,))
        conn.commit()
        flash('Estudiante eliminado correctamente.', 'info')

    conn.close()
    return redirect(url_for('dashboard'))


# --- RUTAS PARA VER Y DESCARGAR ARCHIVOS ---
@app.route('/uploads/<filename>')
@login_required
def uploaded_file(filename):
    as_attachment = request.args.get('download') == '1'
    return send_from_directory(
        app.config['UPLOAD_FOLDER'],
        filename,
        as_attachment=as_attachment
    )


if __name__ == '__main__':
    init_db()
    app.run(debug=True, host="127.0.0.1",
            port=5004)