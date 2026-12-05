import os
from datetime import timedelta
from PIL import Image
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))

from routes.embed_routes import embed_bp
from routes.extract_routes import extract_bp
from routes.detect_routes import detect_bp
from routes.auth_routes import auth_bp
from routes.history_routes import history_bp
from routes.admin_routes import admin_bp

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 100))

# Allow high-resolution local images up to 200 megapixels while blocking decompression bombs
Image.MAX_IMAGE_PIXELS = 200_000_000

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, 'templates'),
    static_folder=os.path.join(BASE_DIR, 'static')
)

# Trust X-Forwarded-Proto/Host behind Vercel edge proxy so OAuth callback URLs use https://
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Session cookie signing key & strict cross-device isolation settings
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32)
IS_PROD = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = IS_PROD
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=14)

# Enforce configurable upload limit (100 MB default locally) & disable stale dev caching
app.config['MAX_CONTENT_LENGTH'] = MAX_UPLOAD_MB * 1024 * 1024
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0


@app.after_request
def add_header(response):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, post-check=0, pre-check=0, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '-1'
    return response


try:
    UPLOAD_FOLDER = '/tmp/uploads' if os.name != 'nt' else 'uploads'
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
except Exception:
    pass


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(e):
    return jsonify({
        "error": f"The selected file is too large. Maximum upload size is {MAX_UPLOAD_MB} MB."
    }), 413


@app.route('/')
def index():
    return render_template("index.html")


@app.route('/privacy')
def privacy():
    return render_template("privacy.html")


# Feature routes
app.register_blueprint(embed_bp)
app.register_blueprint(extract_bp)
app.register_blueprint(detect_bp)
app.register_blueprint(auth_bp)
app.register_blueprint(history_bp)
app.register_blueprint(admin_bp)

if __name__ == '__main__':
    app.run()
