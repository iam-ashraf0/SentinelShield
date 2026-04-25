from flask import Flask, request, redirect, render_template, jsonify, session, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import subprocess
import re
import datetime
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-to-a-random-secret'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///waf.db'
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# ---------- Database Models ----------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class AttackLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    ip = db.Column(db.String(45))
    path = db.Column(db.String(500))
    attack_type = db.Column(db.String(50))
    payload = db.Column(db.Text)

class AllowedLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    ip = db.Column(db.String(45))
    path = db.Column(db.String(500))

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ---------- Java Integration ----------
def java_pattern_check(payload):
    """Call Java class to check for malicious patterns. Returns list of attack types."""
    # Ensure the Java class is compiled: javac pattern_checker.java
    try:
        result = subprocess.run(
            ['java', 'pattern_checker', payload],
            capture_output=True, text=True, timeout=2
        )
        if result.returncode == 0:
            return result.stdout.strip().split(',') if result.stdout.strip() else []
        else:
            return []
    except Exception:
        # Fallback to Python pattern if Java fails
        return python_pattern_check(payload)

def python_pattern_check(payload):
    """Backup pattern-checker in Python (same regexes as Java)."""
    patterns = {
        'sql_injection': r"(?i)(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b|--|\bOR\b.*=|\bAND\b.*=)",
        'xss': r"(?i)(<script>|javascript:|onerror=|onload=)",
        'command_injection': r"(?i)(;|\||`|\$\(|\${)",
        'path_traversal': r"\.\./|\.\.\\",
    }
    detected = []
    for attack, pattern in patterns.items():
        if re.search(pattern, payload):
            detected.append(attack)
    return detected

# ---------- WAF Logic ----------
def is_attack(payload):
    """Combine Java and Python checks."""
    # Use Java if available, else Python
    if os.path.exists('pattern_checker.class'):
        return java_pattern_check(payload)
    else:
        return python_pattern_check(payload)

# ---------- Routes ----------
@app.route('/')
def home():
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('dashboard'))
        flash('Invalid credentials', 'danger')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    total_attacks = AttackLog.query.count()
    total_allowed = AllowedLog.query.count()
    # Pie chart data: count by attack type
    attack_stats = db.session.query(AttackLog.attack_type, db.func.count(AttackLog.id)).group_by(AttackLog.attack_type).all()
    attack_labels = [a[0] for a in attack_stats]
    attack_counts = [a[1] for a in attack_stats]
    recent_attacks = AttackLog.query.order_by(AttackLog.timestamp.desc()).limit(10).all()
    return render_template('dashboard.html',
                           total_attacks=total_attacks,
                           total_allowed=total_allowed,
                           attack_labels=attack_labels,
                           attack_counts=attack_counts,
                           recent_attacks=recent_attacks)

# This is the proxy endpoint that sits in front of your real app
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def proxy(path):
    # Check the full request for attacks
    full_payload = request.query_string.decode() + ' ' + request.get_data(as_text=True)
    attacks_detected = is_attack(full_payload)

    if attacks_detected:
        # Log attack
        attack_log = AttackLog(
            ip=request.remote_addr,
            path=request.path,
            attack_type=','.join(attacks_detected),
            payload=full_payload[:300]
        )
        db.session.add(attack_log)
        db.session.commit()
        # Block and show a nice blocked page
        return render_template('blocked.html', attack_types=attacks_detected), 403
    else:
        # Log allowed
        allowed = AllowedLog(ip=request.remote_addr, path=request.path)
        db.session.add(allowed)
        db.session.commit()
        # Forward the request to the backend app (e.g., on port 8000)
        # For demo, we just return a message that it would pass through
        return f"Request to /{path} allowed (would forward to real app).", 200

@app.route('/api/attack_data')
@login_required
def attack_data():
    # Return last 20 attacks as JSON
    attacks = AttackLog.query.order_by(AttackLog.timestamp.desc()).limit(20).all()
    return jsonify([{
        'time': a.timestamp.strftime('%H:%M:%S'),
        'ip': a.ip,
        'type': a.attack_type,
        'path': a.path
    } for a in attacks])

@app.route('/api/blocked_stats')
@login_required
def blocked_stats():
    total = AttackLog.query.count()
    allowed = AllowedLog.query.count()
    return jsonify({'blocked': total, 'allowed': allowed})

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        # Create default admin if not exists
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin')
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
    app.run(debug=True, port=5000)