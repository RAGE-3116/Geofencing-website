# GeoRegistry

GeoRegistry is a Flask web application for geofenced land registration, property verification, and timed auctions. It uses a clean static frontend, Leaflet maps, SQLite storage, password hashing, session-backed ownership checks, and Render-ready deployment config.

## Features

- Interactive geofencing map with polygon property boundaries
- Owner search and verified/pending parcel status
- Secure signup/login with hashed passwords
- Session-protected property creation, deletion, auction creation, and bidding
- Admin-secret protected property verification
- Timed auctions with bid history and automatic ownership transfer
- Render deployment with Gunicorn and persistent SQLite disk storage
- Optional Cloudinary JSON backups

## Live Demo

**🔗 https://geofencing-website.onrender.com**

## Quick Start

```bash
pip install -r requirements.txt
python app.py
```

Then open `http://localhost:5000`.

For local admin verification, set an admin secret before starting:

```bash
$env:ADMIN_SECRET="choose-a-secret"
python app.py
```

## Project Structure

```text
app.py                 Flask backend and API
render.yaml            Render deployment configuration
requirements.txt       Python dependencies
runtime.txt            Python runtime version
static/
  index.html           Home page
  map.html             Geofencing map
  login.html           Login and signup
  profile.html         Owner dashboard
  auctions.html        Auction market
  verify.html          Admin verification queue
  about.html           Project summary
  css/style.css        Shared design system
  js/app.js            Shared frontend helpers
```

## Render Deployment

The included `render.yaml` runs the app with `gunicorn app:app`, creates a persistent disk at `/var/data`, and stores the SQLite database at `/var/data/land_registry.db`.

Render generates:

- `SECRET_KEY`
- `ADMIN_SECRET`

Optional Cloudinary variables:

- `CLOUDINARY_CLOUD_NAME`
- `CLOUDINARY_API_KEY`
- `CLOUDINARY_API_SECRET`

## Usage

1. Create an account on the Login page.
2. Add a property from Profile using JSON polygon coordinates:

```json
[[28.5355, 77.3910], [28.5365, 77.3910], [28.5365, 77.3920], [28.5355, 77.3920]]
```

3. Open Verify, enter the configured admin secret, and approve the property.
4. View the parcel on the Map page.
5. Create an auction from the verified property in Profile.
6. Other logged-in users can bid from Auctions.

## Security Notes

This project is much safer than the original demo version: passwords are hashed, sensitive ownership actions use server sessions, admin verification uses an environment secret, and production responses include basic security headers.

For a real land-record system, add CSRF protection, server-side roles, rate limiting, audit logs, and a production database such as PostgreSQL.
