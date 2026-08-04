from datetime import datetime
import json
import os
import sqlite3

from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory, session
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

app = Flask(__name__, static_folder='static')
app.config.update(
    SECRET_KEY=os.getenv('SECRET_KEY', os.getenv('FLASK_SECRET_KEY', 'change-this-secret-before-production')),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('RENDER', '').lower() == 'true',
    JSON_SORT_KEYS=False,
)

allowed_origins = [origin.strip() for origin in os.getenv('ALLOWED_ORIGINS', '').split(',') if origin.strip()]
if allowed_origins:
    CORS(app, origins=allowed_origins, supports_credentials=True)

DATABASE = os.getenv('DATABASE_PATH', os.path.join(os.getcwd(), 'land_registry.db'))
ADMIN_SECRET = os.getenv('ADMIN_SECRET', '')

CLOUDINARY_ENABLED = False
try:
    import cloudinary
    import cloudinary.uploader

    cloud_name = os.getenv('CLOUDINARY_CLOUD_NAME')
    api_key = os.getenv('CLOUDINARY_API_KEY')
    api_secret = os.getenv('CLOUDINARY_API_SECRET')

    if all([cloud_name, api_key, api_secret]):
        cloudinary.config(cloud_name=cloud_name, api_key=api_key, api_secret=api_secret)
        CLOUDINARY_ENABLED = True
        print('Cloudinary configured successfully')
    else:
        print('Cloudinary is not configured; cloud backups are disabled')
except ImportError:
    print('Cloudinary package is not installed; cloud backups are disabled')


@app.after_request
def apply_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    if os.getenv('RENDER', '').lower() == 'true':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


def init_db():
    db_dir = os.path.dirname(DATABASE)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        '''
    )

    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS properties (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            property_name TEXT NOT NULL,
            coords TEXT NOT NULL,
            verified INTEGER DEFAULT 0,
            cloudinary_url TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        '''
    )

    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS auctions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            property_id INTEGER NOT NULL,
            property_name TEXT NOT NULL,
            owner TEXT NOT NULL,
            starting_bid REAL NOT NULL,
            current_bid REAL NOT NULL,
            description TEXT,
            start_time REAL NOT NULL,
            end_time REAL NOT NULL,
            status TEXT DEFAULT 'active',
            winner TEXT,
            cloudinary_backup_url TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (property_id) REFERENCES properties(id)
        )
        '''
    )

    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS bids (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            auction_id INTEGER NOT NULL,
            bidder TEXT NOT NULL,
            amount REAL NOT NULL,
            timestamp REAL NOT NULL,
            FOREIGN KEY (auction_id) REFERENCES auctions(id)
        )
        '''
    )

    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def is_password_hash(value):
    return isinstance(value, str) and value.startswith(('scrypt:', 'pbkdf2:', 'argon2:'))


def verify_password(stored_password, password):
    if is_password_hash(stored_password):
        return check_password_hash(stored_password, password)
    return stored_password == password


def validate_credentials(username, password):
    if not isinstance(username, str) or not isinstance(password, str):
        return False
    return 3 <= len(username.strip()) <= 40 and 8 <= len(password) <= 128


def require_login():
    username = session.get('username')
    if not username:
        return None, (jsonify({'success': False, 'message': 'Please login to continue'}), 401)
    return username, None


def validate_polygon(coords_text):
    coords = json.loads(coords_text)
    if not isinstance(coords, list) or len(coords) < 3:
        raise ValueError('A property boundary needs at least three coordinate points')

    for point in coords:
        if not isinstance(point, list) or len(point) != 2:
            raise ValueError('Each coordinate must be [latitude, longitude]')
        lat, lng = point
        if not isinstance(lat, (int, float)) or not isinstance(lng, (int, float)):
            raise ValueError('Coordinates must be numbers')
        if not -90 <= lat <= 90 or not -180 <= lng <= 180:
            raise ValueError('Coordinates are outside valid latitude/longitude ranges')

    return coords


def backup_to_cloudinary(data_type, data):
    if not CLOUDINARY_ENABLED:
        return None

    try:
        json_data = json.dumps(data, indent=2)
        temp_filename = f"{data_type}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        temp_dir = '/tmp' if os.name != 'nt' else os.getenv('TEMP', '.')
        temp_path = os.path.join(temp_dir, temp_filename)

        with open(temp_path, 'w', encoding='utf-8') as f:
            f.write(json_data)

        result = cloudinary.uploader.upload(
            temp_path,
            resource_type='raw',
            public_id=f'land_registry_backup/{data_type}_latest',
            overwrite=True,
            folder='land_registry_backup',
        )

        os.remove(temp_path)
        return result.get('secure_url')
    except Exception as e:
        print(f'Cloudinary backup error: {e}')
        return None


@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


@app.route('/<path:path>')
def serve_static(path):
    return send_from_directory('static', path)


@app.route('/signup', methods=['POST'])
def signup():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not validate_credentials(username, password):
        return jsonify({'success': False, 'message': 'Use a 3-40 character username and an 8+ character password'}), 400

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('INSERT INTO users (username, password) VALUES (?, ?)', (username, generate_password_hash(password)))
        conn.commit()

        cursor.execute('SELECT id, username, created_at FROM users')
        backup_to_cloudinary('users', [dict(row) for row in cursor.fetchall()])
        conn.close()

        return jsonify({'success': True, 'message': 'Signup successful'})
    except sqlite3.IntegrityError:
        return jsonify({'success': False, 'message': 'Username already exists'}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()

    valid_user = False
    if user:
        stored_password = user['password']
        valid_user = verify_password(stored_password, password)
        if valid_user and not is_password_hash(stored_password):
            cursor.execute('UPDATE users SET password = ? WHERE id = ?', (generate_password_hash(password), user['id']))
            conn.commit()

    conn.close()

    if valid_user:
        session['username'] = username
        return jsonify({'success': True, 'username': username})
    return jsonify({'success': False, 'message': 'Invalid credentials'}), 401


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'success': True})


@app.route('/api/me', methods=['GET'])
def me():
    return jsonify({'authenticated': bool(session.get('username')), 'username': session.get('username')})


@app.route('/api/properties', methods=['GET'])
def get_properties():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM properties ORDER BY created_at DESC')
    properties = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(properties)


@app.route('/api/add-property', methods=['POST'])
def add_property():
    owner, error_response = require_login()
    if error_response:
        return error_response

    data = request.get_json(silent=True) or {}
    property_name = (data.get('property_name') or '').strip()
    coords = data.get('coords')

    if not all([property_name, coords]):
        return jsonify({'success': False, 'message': 'Property name and coordinates are required'}), 400

    try:
        validate_polygon(coords)

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO properties (owner, property_name, coords, verified) VALUES (?, ?, ?, 0)',
            (owner, property_name, coords),
        )
        property_id = cursor.lastrowid
        conn.commit()

        cursor.execute('SELECT * FROM properties')
        backup_url = backup_to_cloudinary('properties', [dict(row) for row in cursor.fetchall()])
        if backup_url:
            cursor.execute('UPDATE properties SET cloudinary_url = ? WHERE id = ?', (backup_url, property_id))
            conn.commit()

        cursor.execute('SELECT * FROM properties WHERE id = ?', (property_id,))
        new_property = dict(cursor.fetchone())
        conn.close()

        return jsonify({'success': True, 'message': 'Property added successfully', 'property': new_property})
    except json.JSONDecodeError:
        return jsonify({'success': False, 'message': 'Invalid JSON format for coordinates'}), 400
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/verify-property', methods=['POST'])
def verify_property():
    if not ADMIN_SECRET:
        return jsonify({'success': False, 'message': 'Admin verification is not configured'}), 403
    if request.headers.get('X-Admin-Secret', '') != ADMIN_SECRET:
        return jsonify({'success': False, 'message': 'Admin authorization failed'}), 403

    data = request.get_json(silent=True) or {}
    property_id = data.get('id')

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('UPDATE properties SET verified = 1 WHERE id = ?', (property_id,))
        conn.commit()

        if cursor.rowcount == 0:
            conn.close()
            return jsonify({'success': False, 'message': 'Property not found'}), 404

        cursor.execute('SELECT * FROM properties')
        backup_to_cloudinary('properties', [dict(row) for row in cursor.fetchall()])
        conn.close()

        return jsonify({'success': True, 'message': 'Property verified'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/auctions', methods=['GET'])
def get_auctions():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM auctions ORDER BY created_at DESC')
    auctions = [dict(row) for row in cursor.fetchall()]

    for auction in auctions:
        cursor.execute(
            'SELECT bidder, amount, timestamp FROM bids WHERE auction_id = ? ORDER BY amount DESC',
            (auction['id'],),
        )
        auction['bids'] = [dict(row) for row in cursor.fetchall()]

    current_time = datetime.now().timestamp()
    properties_updated = False

    for auction in auctions:
        if auction['end_time'] < current_time and auction['status'] == 'active':
            cursor.execute('UPDATE auctions SET status = ? WHERE id = ?', ('ended', auction['id']))
            auction['status'] = 'ended'

            if auction['bids']:
                winner = auction['bids'][0]['bidder']
                cursor.execute('UPDATE properties SET owner = ? WHERE id = ?', (winner, auction['property_id']))
                cursor.execute('UPDATE auctions SET winner = ? WHERE id = ?', (winner, auction['id']))
                auction['winner'] = winner
                properties_updated = True

    conn.commit()

    if properties_updated:
        cursor.execute('SELECT * FROM properties')
        backup_to_cloudinary('properties', [dict(row) for row in cursor.fetchall()])

    conn.close()
    return jsonify(auctions)


@app.route('/api/create-auction', methods=['POST'])
def create_auction():
    owner, error_response = require_login()
    if error_response:
        return error_response

    data = request.get_json(silent=True) or {}
    property_id = data.get('property_id')
    starting_bid = data.get('starting_bid')
    duration_hours = data.get('duration_hours')
    description = (data.get('description') or '').strip()

    if not all([property_id, starting_bid, duration_hours]):
        return jsonify({'success': False, 'message': 'All fields required'}), 400

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM properties WHERE id = ?', (property_id,))
        property_obj = cursor.fetchone()

        if not property_obj:
            conn.close()
            return jsonify({'success': False, 'message': 'Property not found'}), 404

        property_dict = dict(property_obj)
        if property_dict['owner'] != owner:
            conn.close()
            return jsonify({'success': False, 'message': 'You can only auction your own properties'}), 403
        if property_dict['verified'] != 1:
            conn.close()
            return jsonify({'success': False, 'message': 'Only verified properties can be auctioned'}), 400

        cursor.execute('SELECT * FROM auctions WHERE property_id = ? AND status = ?', (property_id, 'active'))
        if cursor.fetchone():
            conn.close()
            return jsonify({'success': False, 'message': 'Property already in auction'}), 400

        current_time = datetime.now().timestamp()
        end_time = current_time + (float(duration_hours) * 3600)
        start_bid = float(starting_bid)
        if start_bid <= 0 or float(duration_hours) <= 0:
            conn.close()
            return jsonify({'success': False, 'message': 'Bid and duration must be greater than zero'}), 400

        cursor.execute(
            '''
            INSERT INTO auctions (property_id, property_name, owner, starting_bid, current_bid,
                                  description, start_time, end_time, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (property_id, property_dict['property_name'], owner, start_bid, start_bid, description, current_time, end_time, 'active'),
        )

        auction_id = cursor.lastrowid
        conn.commit()

        cursor.execute('SELECT * FROM auctions WHERE id = ?', (auction_id,))
        new_auction = dict(cursor.fetchone())
        new_auction['bids'] = []

        cursor.execute('SELECT * FROM auctions')
        backup_to_cloudinary('auctions', [dict(row) for row in cursor.fetchall()])
        conn.close()

        return jsonify({'success': True, 'message': 'Auction created successfully', 'auction': new_auction})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/delete-property', methods=['POST'])
def delete_property():
    owner, error_response = require_login()
    if error_response:
        return error_response

    data = request.get_json(silent=True) or {}
    property_id = data.get('id')

    if not property_id:
        return jsonify({'success': False, 'message': 'Property ID required'}), 400

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM properties WHERE id = ? AND owner = ?', (property_id, owner))
        property_obj = cursor.fetchone()

        if not property_obj:
            conn.close()
            return jsonify({'success': False, 'message': 'Property not found or does not belong to you'}), 404

        cursor.execute('SELECT * FROM auctions WHERE property_id = ? AND status = ?', (property_id, 'active'))
        if cursor.fetchone():
            conn.close()
            return jsonify({'success': False, 'message': 'Cannot delete property in active auction'}), 400

        cursor.execute('DELETE FROM properties WHERE id = ?', (property_id,))
        conn.commit()

        cursor.execute('SELECT * FROM properties')
        backup_to_cloudinary('properties', [dict(row) for row in cursor.fetchall()])
        conn.close()

        return jsonify({'success': True, 'message': 'Property deleted successfully'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/delete-account', methods=['POST'])
def delete_account():
    username, error_response = require_login()
    if error_response:
        return error_response

    data = request.get_json(silent=True) or {}
    password = data.get('password') or ''

    if not password:
        return jsonify({'success': False, 'message': 'Password required'}), 400

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cursor.fetchone()

        if not user or not verify_password(user['password'], password):
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid credentials'}), 401

        cursor.execute('SELECT COUNT(*) as count FROM auctions WHERE owner = ? AND status = ?', (username, 'active'))
        active_auctions = cursor.fetchone()['count']
        if active_auctions > 0:
            conn.close()
            return jsonify({'success': False, 'message': 'Cannot delete account with active auctions. Please wait for auctions to end.'}), 400

        cursor.execute('DELETE FROM bids WHERE bidder = ?', (username,))
        cursor.execute('DELETE FROM properties WHERE owner = ?', (username,))
        cursor.execute('DELETE FROM auctions WHERE owner = ?', (username,))
        cursor.execute('DELETE FROM users WHERE username = ?', (username,))
        conn.commit()

        cursor.execute('SELECT id, username, created_at FROM users')
        backup_to_cloudinary('users', [dict(row) for row in cursor.fetchall()])
        cursor.execute('SELECT * FROM properties')
        backup_to_cloudinary('properties', [dict(row) for row in cursor.fetchall()])
        conn.close()

        session.clear()
        return jsonify({'success': True, 'message': 'Account deleted successfully'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/bid', methods=['POST'])
def place_bid():
    bidder, error_response = require_login()
    if error_response:
        return error_response

    data = request.get_json(silent=True) or {}
    auction_id = data.get('auction_id')
    amount = data.get('amount')

    if not all([auction_id, amount]):
        return jsonify({'success': False, 'message': 'Auction and bid amount are required'}), 400

    try:
        bid_amount = float(amount)
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM auctions WHERE id = ?', (auction_id,))
        auction = cursor.fetchone()

        if not auction:
            conn.close()
            return jsonify({'success': False, 'message': 'Auction not found'}), 404

        auction_dict = dict(auction)
        current_time = datetime.now().timestamp()
        if auction_dict['end_time'] < current_time or auction_dict['status'] != 'active':
            conn.close()
            return jsonify({'success': False, 'message': 'Auction has ended'}), 400
        if bidder == auction_dict['owner']:
            conn.close()
            return jsonify({'success': False, 'message': 'Owners cannot bid on their own auctions'}), 400
        if bid_amount <= auction_dict['current_bid']:
            conn.close()
            return jsonify({'success': False, 'message': f'Bid must be higher than current bid of ${auction_dict["current_bid"]}'}), 400

        cursor.execute('INSERT INTO bids (auction_id, bidder, amount, timestamp) VALUES (?, ?, ?, ?)', (auction_id, bidder, bid_amount, current_time))
        cursor.execute('UPDATE auctions SET current_bid = ? WHERE id = ?', (bid_amount, auction_id))
        conn.commit()

        cursor.execute('SELECT * FROM bids')
        backup_to_cloudinary('bids', [dict(row) for row in cursor.fetchall()])
        conn.close()

        return jsonify({'success': True, 'message': 'Bid placed successfully', 'current_bid': bid_amount})
    except ValueError:
        return jsonify({'success': False, 'message': 'Bid amount must be a valid number'}), 400
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


init_db()

if __name__ == '__main__':
    print('\n' + '=' * 50)
    print('DIGITAL LAND REGISTRY - SERVER STARTING')
    print('=' * 50)
    print('Database initialized')
    print('Cloud backups enabled' if CLOUDINARY_ENABLED else 'Cloud backups disabled')
    print('\nPress CTRL+C to stop the server')
    print('=' * 50 + '\n')

    port = int(os.environ.get('PORT', 5000))
    is_production = os.getenv('RENDER', '').lower() == 'true'
    app.run(host='0.0.0.0', port=port, debug=not is_production)
