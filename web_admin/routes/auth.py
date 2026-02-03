"""
Authentication routes for web admin
"""
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
import functools
import logging

logger = logging.getLogger(__name__)

bp = Blueprint('auth', __name__, url_prefix='/auth')

# Try to import database, but allow graceful fallback
try:
    from database.models import User
    from database.connection import init_db, test_connection
    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False
    logger.warning("Database module not available - using local auth fallback")


def login_required(f):
    """Decorator to require login"""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('auth.login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    """Decorator to require admin role"""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('auth.login', next=request.url))
        if session.get('role') != 'admin':
            flash('Admin access required.', 'danger')
            return redirect(url_for('dashboard.dashboard'))
        return f(*args, **kwargs)
    return decorated_function


@bp.route('/login', methods=['GET', 'POST'])
def login():
    """Login page"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            flash('Please enter both username and password.', 'danger')
            return render_template('auth/login.html')
        
        if DB_AVAILABLE:
            user = User.authenticate(username, password)
            if user:
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['role'] = user['role']
                flash(f'Welcome back, {user["username"]}!', 'success')
                
                next_page = request.args.get('next')
                if next_page:
                    return redirect(next_page)
                return redirect(url_for('dashboard.dashboard'))
            else:
                flash('Invalid username or password.', 'danger')
        else:
            # Local fallback for demo
            if username == 'admin' and password == 'admin':
                session['user_id'] = 1
                session['username'] = 'admin'
                session['role'] = 'admin'
                flash('Welcome, Admin! (Demo mode)', 'success')
                return redirect(url_for('dashboard.dashboard'))
            else:
                flash('Invalid credentials. Demo: admin/admin', 'danger')
    
    return render_template('auth/login.html')


@bp.route('/signup', methods=['GET', 'POST'])
def signup():
    """Signup page"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        role = request.form.get('role', 'client')
        
        # Validation
        errors = []
        if not username or len(username) < 3:
            errors.append('Username must be at least 3 characters.')
        if not email or '@' not in email:
            errors.append('Please enter a valid email address.')
        if not password or len(password) < 6:
            errors.append('Password must be at least 6 characters.')
        if password != confirm_password:
            errors.append('Passwords do not match.')
        if role not in ['admin', 'client']:
            errors.append('Invalid role selected.')
        
        if errors:
            for error in errors:
                flash(error, 'danger')
            return render_template('auth/signup.html')
        
        if DB_AVAILABLE:
            # Check if user exists
            if User.get_by_username(username):
                flash('Username already exists.', 'danger')
                return render_template('auth/signup.html')
            
            if User.get_by_email(email):
                flash('Email already registered.', 'danger')
                return render_template('auth/signup.html')
            
            # Create user
            user_id = User.create(username, email, password, role)
            if user_id:
                flash('Account created successfully! Please log in.', 'success')
                return redirect(url_for('auth.login'))
            else:
                flash('Failed to create account. Please try again.', 'danger')
        else:
            flash('Database not available. Please configure Supabase connection.', 'warning')
    
    return render_template('auth/signup.html')


@bp.route('/logout')
def logout():
    """Logout"""
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('auth.login'))


@bp.route('/profile')
@login_required
def profile():
    """User profile page"""
    user = None
    if DB_AVAILABLE:
        user = User.get_by_id(session['user_id'])
    
    if not user:
        user = {
            'id': session.get('user_id'),
            'username': session.get('username'),
            'role': session.get('role'),
            'email': 'demo@example.com'
        }
    
    return render_template('auth/profile.html', user=user)
