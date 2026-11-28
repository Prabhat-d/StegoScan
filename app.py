import os
from PIL import Image
from flask import Flask, jsonify, render_template
from werkzeug.exceptions import RequestEntityTooLarge

from routes.embed_routes import embed_bp
from routes.extract_routes import extract_bp
from routes.detect_routes import detect_bp

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 100))

# Allow high-resolution local images up to 200 megapixels while blocking decompression bombs
Image.MAX_IMAGE_PIXELS = 200_000_000

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, 'templates'),
    static_folder=os.path.join(BASE_DIR, 'static')
)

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


# Feature routes
app.register_blueprint(embed_bp)
app.register_blueprint(extract_bp)
app.register_blueprint(detect_bp)

if __name__ == '__main__':
    app.run()
