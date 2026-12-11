import os
import re
import secrets
import json
import base64
from datetime import date, datetime
from functools import wraps
from urllib import error as urllib_error
from urllib import request as urllib_request
from urllib import parse as urllib_parse
from uuid import uuid4

from flask import Flask, flash, redirect, render_template, request, send_from_directory, session, url_for
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import or_
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


ALLOWED_EVIDENCE_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "webp"}
PHONE_PATTERN = r"^[0-9+\-\s]{7,20}$"
INDIAN_PHONE_PATTERN = r"^[6-9]\d{9}$"
BODY_STATUSES = {"Unclaimed", "Claimed", "Cremated"}
BODY_GENDERS = {"Male", "Female", "Unknown"}
STAFF_ROLES = {"Admin", "Nurse", "Police"}


def create_app():
    app = Flask(__name__)
    app.config.from_pyfile("config.py")
    env_overrides = {
        "SECRET_KEY": os.environ.get("SECRET_KEY"),
        "SQLALCHEMY_DATABASE_URI": os.environ.get("SQLALCHEMY_DATABASE_URI"),
        "OTP_LENGTH": os.environ.get("OTP_LENGTH"),
        "OTP_TTL_SECONDS": os.environ.get("OTP_TTL_SECONDS"),
        "OTP_RESEND_COOLDOWN_SECONDS": os.environ.get("OTP_RESEND_COOLDOWN_SECONDS"),
        "OTP_DEV_SHOW_IN_FLASH": os.environ.get("OTP_DEV_SHOW_IN_FLASH"),
        "OTP_WEBHOOK_URL": os.environ.get("OTP_WEBHOOK_URL"),
        "OTP_WEBHOOK_TOKEN": os.environ.get("OTP_WEBHOOK_TOKEN"),
        "TWILIO_ACCOUNT_SID": os.environ.get("TWILIO_ACCOUNT_SID"),
        "TWILIO_AUTH_TOKEN": os.environ.get("TWILIO_AUTH_TOKEN"),
        "TWILIO_VERIFY_SERVICE_SID": os.environ.get("TWILIO_VERIFY_SERVICE_SID"),
        "DEFAULT_ADMIN_PHONE": os.environ.get("DEFAULT_ADMIN_PHONE"),
    }
    for key, value in env_overrides.items():
        if value not in (None, ""):
            app.config[key] = value
    app.config.setdefault(
        "CLAIM_EVIDENCE_UPLOAD_FOLDER",
        os.path.join(app.instance_path, "uploads", "claim_evidence"),
    )
    app.config.setdefault("OTP_LENGTH", 6)
    app.config.setdefault("OTP_TTL_SECONDS", 300)
    app.config.setdefault("OTP_RESEND_COOLDOWN_SECONDS", 30)
    app.config.setdefault("OTP_DEV_SHOW_IN_FLASH", True)
    app.config.setdefault("OTP_WEBHOOK_URL", "")
    app.config.setdefault("OTP_WEBHOOK_TOKEN", "")
    app.config.setdefault("TWILIO_ACCOUNT_SID", "")
    app.config.setdefault("TWILIO_AUTH_TOKEN", "")
    app.config.setdefault("TWILIO_VERIFY_SERVICE_SID", "")
    app.config.setdefault("DEFAULT_ADMIN_PHONE", "9999999999")
    app.config["OTP_LENGTH"] = int(app.config["OTP_LENGTH"])
    app.config["OTP_TTL_SECONDS"] = int(app.config["OTP_TTL_SECONDS"])
    app.config["OTP_RESEND_COOLDOWN_SECONDS"] = int(app.config["OTP_RESEND_COOLDOWN_SECONDS"])
    app.config["OTP_DEV_SHOW_IN_FLASH"] = str(app.config["OTP_DEV_SHOW_IN_FLASH"]).lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    return app


app = create_app()
db = SQLAlchemy()
db.init_app(app)
migrate = Migrate(app, db)


class Role(db.Model):
    r_id = db.Column(db.Integer, primary_key=True)
    rolename = db.Column(db.String(50), unique=True, nullable=False)


class User(db.Model):
    u_id = db.Column(db.Integer, primary_key=True)
    u_email = db.Column(db.String(120), unique=True, nullable=False)
    u_password = db.Column(db.String(255), nullable=False)
    u_phone = db.Column(db.String(20), unique=True, index=True)
    fk_r_id = db.Column(db.Integer, db.ForeignKey(Role.r_id), nullable=False)
    u_is_active = db.Column(db.Boolean, nullable=False, default=True)
    role = db.relationship(Role, backref="users", lazy=True)


class DeadBody(db.Model):
    body_id = db.Column(db.Integer, primary_key=True)
    tag_number = db.Column(db.String(40), unique=True, nullable=False)
    gender = db.Column(db.String(20), nullable=False)
    approx_age = db.Column(db.Integer)
    height = db.Column(db.String(20))
    body_build = db.Column(db.String(20))
    complexion = db.Column(db.String(20))
    identifying_marks = db.Column(db.String(250))
    clothing_description = db.Column(db.String(250))
    missing_teeth = db.Column(db.Integer)
    dental_notes = db.Column(db.String(250))
    date_found = db.Column(db.Date, nullable=False, default=date.today)
    found_location = db.Column(db.String(150), nullable=False)
    registered_by = db.Column(db.String(120), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="Unclaimed")
    cremation_date = db.Column(db.Date)
    death_certificate = db.Column(db.String(120))


class ClaimRequest(db.Model):
    claim_id = db.Column(db.Integer, primary_key=True)
    body_id = db.Column(db.Integer, db.ForeignKey(DeadBody.body_id), nullable=False)
    claimant_name = db.Column(db.String(120), nullable=False)
    claimant_email = db.Column(db.String(120), nullable=False)
    claimant_phone = db.Column(db.String(25), nullable=False)
    claimant_relation = db.Column(db.String(80), nullable=False)
    evidence_note = db.Column(db.String(250))
    evidence_file = db.Column(db.String(255))
    submitted_on = db.Column(db.Date, nullable=False, default=date.today)
    status = db.Column(db.String(20), nullable=False, default="Pending")
    reviewed_by = db.Column(db.String(120))
    review_note = db.Column(db.String(250))
    body = db.relationship(DeadBody, backref="claims", lazy=True)


class Notification(db.Model):
    notification_id = db.Column(db.Integer, primary_key=True)
    recipient_email = db.Column(db.String(120), nullable=False, index=True)
    title = db.Column(db.String(120), nullable=False)
    message = db.Column(db.String(250), nullable=False)
    link = db.Column(db.String(255))
    is_read = db.Column(db.Boolean, nullable=False, default=False)
    created_on = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class AuditLog(db.Model):
    audit_id = db.Column(db.Integer, primary_key=True)
    entity_type = db.Column(db.String(40), nullable=False)
    entity_id = db.Column(db.Integer)
    action = db.Column(db.String(80), nullable=False)
    actor_email = db.Column(db.String(120), nullable=False)
    details = db.Column(db.String(500))
    created_on = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


def get_or_create_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {
        "csrf_token": get_or_create_csrf_token(),
        "display_evidence_name": display_evidence_name,
    }


@app.before_request
def csrf_protect():
    if request.method != "POST":
        return
    token_in_session = session.get("csrf_token")
    token_from_form = request.form.get("csrf_token")
    if not token_in_session or not token_from_form or token_in_session != token_from_form:
        flash("Invalid CSRF token. Refresh and try again.", "error")
        return redirect(request.referrer or url_for("home_page"))


def current_user():
    user_id = session.get("u_id")
    if not user_id:
        return None
    user = User.query.get(user_id)
    if not user or not user.u_is_active:
        session.clear()
        return None
    session["u_email"] = user.u_email
    session["u_phone"] = normalize_phone(user.u_phone)
    session["fk_r_id"] = user.fk_r_id
    session["role_name"] = user.role.rolename if user.role else None
    return user


def current_role_name():
    user = current_user()
    return user.role.rolename if user and user.role else None


def login_user(user):
    session["u_id"] = user.u_id
    session["u_email"] = user.u_email
    session["u_phone"] = normalize_phone(user.u_phone)
    session["fk_r_id"] = user.fk_r_id
    session["role_name"] = user.role.rolename if user.role else None
    session.pop("public_login_source", None)
    get_or_create_csrf_token()


def role_id_by_name(role_name):
    role = Role.query.filter_by(rolename=role_name).first()
    return role.r_id if role else None


def role_required(*allowed_roles):
    def decorator(func):
        @wraps(func)
        def wrapped(*args, **kwargs):
            role_name = current_role_name()
            if role_name not in allowed_roles:
                flash("You do not have permission to access this page.", "error")
                return redirect(url_for("dashboard_page"))
            return func(*args, **kwargs)

        return wrapped

    return decorator


def is_password_hashed(password_text):
    return password_text.startswith("scrypt:") or password_text.startswith("pbkdf2:")


def verify_user_password(user, candidate_password):
    stored = user.u_password or ""
    if is_password_hashed(stored):
        return check_password_hash(stored, candidate_password)
    if stored == candidate_password:
        user.u_password = generate_password_hash(candidate_password)
        db.session.commit()
        return True
    return False


def parse_optional_int(raw_value, field_name, min_value, max_value):
    value = (raw_value or "").strip()
    if not value:
        return None
    if not value.isdigit():
        raise ValueError(f"{field_name} must be a number.")
    parsed = int(value)
    if parsed < min_value or parsed > max_value:
        raise ValueError(f"{field_name} must be between {min_value} and {max_value}.")
    return parsed


def parse_found_date(raw_value):
    value = (raw_value or "").strip()
    if not value:
        return date.today()
    try:
        found_date = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("Invalid date format.") from exc
    if found_date > date.today():
        raise ValueError("Found date cannot be in the future.")
    return found_date


def normalize_text(raw_value):
    return (raw_value or "").strip()


def normalize_values(source, *names):
    return [normalize_text(source.get(name)) for name in names]


def normalize_phone(value):
    digits = re.sub(r"\D", "", value or "")
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    if digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    return digits


def is_valid_phone(value):
    return bool(re.match(PHONE_PATTERN, value))


def is_valid_indian_phone(value):
    return bool(re.match(INDIAN_PHONE_PATTERN, normalize_phone(value)))


def format_indian_phone(value):
    phone = normalize_phone(value)
    if len(phone) != 10:
        return value
    return f"+91 {phone[:5]} {phone[5:]}"


def make_legacy_email(phone):
    return f"{normalize_phone(phone)}@otp.local"


def make_legacy_password():
    return generate_password_hash(secrets.token_urlsafe(24))


def user_contact(user):
    if not user:
        return ""
    role_name = user.role.rolename if user.role else ""
    if role_name == "Public":
        return normalize_phone(user.u_phone) or normalize_text(user.u_email)
    return normalize_text(user.u_email) or normalize_phone(user.u_phone)


def current_user_contact():
    if session.get("role_name") == "Public":
        return normalize_phone(session.get("u_phone")) or normalize_text(session.get("u_email"))
    return normalize_text(session.get("u_email")) or normalize_phone(session.get("u_phone"))


def indian_phone_to_e164(phone):
    normalized_phone = normalize_phone(phone)
    if not is_valid_indian_phone(normalized_phone):
        raise ValueError("Enter a valid Indian phone number.")
    return f"+91{normalized_phone}"


def twilio_verify_enabled():
    return all(
        normalize_text(app.config.get(setting))
        for setting in ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_VERIFY_SERVICE_SID")
    )


def twilio_verify_request(path, payload):
    account_sid = normalize_text(app.config.get("TWILIO_ACCOUNT_SID"))
    auth_token = normalize_text(app.config.get("TWILIO_AUTH_TOKEN"))
    service_sid = normalize_text(app.config.get("TWILIO_VERIFY_SERVICE_SID"))
    if not (account_sid and auth_token and service_sid):
        raise ValueError("SMS OTP service is not configured.")

    encoded_auth = base64.b64encode(f"{account_sid}:{auth_token}".encode("utf-8")).decode("ascii")
    request_obj = urllib_request.Request(
        f"https://verify.twilio.com/v2/Services/{service_sid}/{path}",
        data=urllib_parse.urlencode(payload).encode("utf-8"),
        headers={
            "Authorization": f"Basic {encoded_auth}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with urllib_request.urlopen(request_obj, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib_error.HTTPError as exc:
        error_body = exc.read().decode("utf-8", errors="ignore")
        try:
            error_data = json.loads(error_body) if error_body else {}
        except json.JSONDecodeError:
            error_data = {}
        message = error_data.get("message") or "Unable to process OTP right now. Please try again."
        raise ValueError(message) from exc
    except urllib_error.URLError as exc:
        raise ValueError("Unable to reach the SMS OTP service right now. Please try again.") from exc


def send_login_otp(phone, otp_code):
    normalized_phone = normalize_phone(phone)
    if twilio_verify_enabled():
        twilio_verify_request(
            "Verifications",
            {"To": indian_phone_to_e164(normalized_phone), "Channel": "sms"},
        )
        return "OTP sent to your phone number."

    webhook_url = normalize_text(app.config.get("OTP_WEBHOOK_URL"))
    if webhook_url:
        payload = json.dumps(
            {
                "phone": normalized_phone,
                "message": f"{otp_code} is your OTP for DeadBody Management login.",
                "otp": otp_code,
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        token = normalize_text(app.config.get("OTP_WEBHOOK_TOKEN"))
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request_obj = urllib_request.Request(
            webhook_url,
            data=payload,
            headers=headers,
            method="POST",
        )
        try:
            with urllib_request.urlopen(request_obj, timeout=10) as response:
                if response.status >= 400:
                    raise ValueError("OTP gateway returned an error response.")
        except (urllib_error.URLError, ValueError) as exc:
            raise ValueError("Unable to send OTP right now. Please try again.") from exc
        return "OTP sent to your phone number."

    if not app.config.get("OTP_DEV_SHOW_IN_FLASH", True):
        raise ValueError(
            "SMS OTP service is not configured. Add Twilio Verify settings before sending OTP."
        )

    print(f"[OTP] Login code for {normalized_phone}: {otp_code}")
    if app.config.get("OTP_DEV_SHOW_IN_FLASH", True):
        return f"OTP generated for testing: {otp_code}"
    return "OTP generated. Check the server console."


def check_login_otp(phone, otp_code):
    if twilio_verify_enabled():
        response = twilio_verify_request(
            "VerificationCheck",
            {"To": indian_phone_to_e164(phone), "Code": normalize_text(otp_code)},
        )
        return normalize_text(response.get("status")).lower() == "approved"
    return normalize_text(otp_code) == normalize_text(get_login_otp_state().get("otp"))


def clear_login_otp():
    session.pop("login_otp", None)


def get_login_otp_state():
    state = session.get("login_otp")
    return state if isinstance(state, dict) else {}


def start_login_otp(user, next_url=""):
    phone = normalize_phone(user.u_phone)
    now_ts = int(datetime.utcnow().timestamp())
    existing_state = get_login_otp_state()
    if (
        existing_state
        and existing_state.get("phone") == phone
        and now_ts - int(existing_state.get("sent_at", 0)) < app.config["OTP_RESEND_COOLDOWN_SECONDS"]
    ):
        wait_seconds = app.config["OTP_RESEND_COOLDOWN_SECONDS"] - (
            now_ts - int(existing_state.get("sent_at", 0))
        )
        raise ValueError(f"Please wait {wait_seconds} seconds before requesting another OTP.")

    otp_code = (
        f"{secrets.randbelow(10 ** app.config['OTP_LENGTH']):0{app.config['OTP_LENGTH']}d}"
        if not twilio_verify_enabled()
        else ""
    )
    session["login_otp"] = {
        "phone": phone,
        "otp": otp_code,
        "expires_at": now_ts + app.config["OTP_TTL_SECONDS"],
        "sent_at": now_ts,
        "next_url": next_url if next_url.startswith("/") else "",
        "provider": "twilio" if twilio_verify_enabled() else "local",
    }
    return send_login_otp(phone, otp_code)


def verify_login_otp(phone, otp_code):
    state = get_login_otp_state()
    normalized_phone = normalize_phone(phone)
    if not state:
        raise ValueError("Request an OTP first.")
    if normalized_phone != state.get("phone"):
        raise ValueError("Enter the same phone number used to request the OTP.")
    if int(datetime.utcnow().timestamp()) > int(state.get("expires_at", 0)):
        clear_login_otp()
        raise ValueError("OTP expired. Request a new one.")
    if not check_login_otp(normalized_phone, otp_code):
        raise ValueError("Invalid OTP.")
    return state


def clear_claim_otp():
    session.pop("claim_otp", None)


def get_claim_otp_state():
    state = session.get("claim_otp")
    return state if isinstance(state, dict) else {}


def get_or_create_public_user(phone):
    normalized_phone = normalize_phone(phone)
    user = User.query.filter_by(u_phone=normalized_phone).first()
    if user:
        return user

    public_role_id = role_id_by_name("Public")
    if not public_role_id:
        raise ValueError("Public role is not configured.")

    user = User(
        u_email=make_legacy_email(normalized_phone),
        u_password=make_legacy_password(),
        u_phone=normalized_phone,
        fk_r_id=public_role_id,
        u_is_active=True,
    )
    db.session.add(user)
    db.session.commit()
    return user


def start_claim_otp(phone, body_id):
    user = get_or_create_public_user(phone)
    normalized_phone = normalize_phone(user.u_phone)
    now_ts = int(datetime.utcnow().timestamp())
    existing_state = get_claim_otp_state()
    if (
        existing_state
        and existing_state.get("phone") == normalized_phone
        and int(existing_state.get("body_id", 0)) == int(body_id)
        and now_ts - int(existing_state.get("sent_at", 0)) < app.config["OTP_RESEND_COOLDOWN_SECONDS"]
    ):
        wait_seconds = app.config["OTP_RESEND_COOLDOWN_SECONDS"] - (
            now_ts - int(existing_state.get("sent_at", 0))
        )
        raise ValueError(f"Please wait {wait_seconds} seconds before requesting another OTP.")

    otp_code = (
        f"{secrets.randbelow(10 ** app.config['OTP_LENGTH']):0{app.config['OTP_LENGTH']}d}"
        if not twilio_verify_enabled()
        else ""
    )
    session["claim_otp"] = {
        "phone": normalized_phone,
        "otp": otp_code,
        "expires_at": now_ts + app.config["OTP_TTL_SECONDS"],
        "sent_at": now_ts,
        "body_id": int(body_id),
        "provider": "twilio" if twilio_verify_enabled() else "local",
    }
    return send_login_otp(normalized_phone, otp_code)


def check_claim_otp(phone, otp_code):
    if twilio_verify_enabled():
        response = twilio_verify_request(
            "VerificationCheck",
            {"To": indian_phone_to_e164(phone), "Code": normalize_text(otp_code)},
        )
        return normalize_text(response.get("status")).lower() == "approved"
    return normalize_text(otp_code) == normalize_text(get_claim_otp_state().get("otp"))


def verify_claim_otp(phone, body_id, otp_code):
    state = get_claim_otp_state()
    normalized_phone = normalize_phone(phone)
    if not state:
        raise ValueError("Request an OTP first.")
    if int(state.get("body_id", 0)) != int(body_id):
        clear_claim_otp()
        raise ValueError("OTP session expired. Request a new OTP.")
    if normalized_phone != state.get("phone"):
        raise ValueError("Enter the same phone number used to request the OTP.")
    if int(datetime.utcnow().timestamp()) > int(state.get("expires_at", 0)):
        clear_claim_otp()
        raise ValueError("OTP expired. Request a new OTP.")
    if not check_claim_otp(normalized_phone, otp_code):
        raise ValueError("Invalid OTP.")
    return state


def redirect_with_flash(endpoint, message, category="error", **values):
    flash(message, category)
    return redirect(url_for(endpoint, **values))


def ensure_upload_folder():
    os.makedirs(app.config["CLAIM_EVIDENCE_UPLOAD_FOLDER"], exist_ok=True)


def allowed_evidence_file(filename):
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    return extension in ALLOWED_EVIDENCE_EXTENSIONS


def save_claim_evidence(uploaded_file):
    if not uploaded_file or not uploaded_file.filename:
        raise ValueError("Supporting document is required for claim submission.")
    filename = secure_filename(uploaded_file.filename)
    if not filename or not allowed_evidence_file(filename):
        raise ValueError("Evidence file must be PDF, PNG, JPG, JPEG, or WEBP.")
    ensure_upload_folder()
    stored_name = f"{date.today().strftime('%Y%m%d')}-{uuid4().hex[:12]}-{filename}"
    uploaded_file.save(os.path.join(app.config["CLAIM_EVIDENCE_UPLOAD_FOLDER"], stored_name))
    return stored_name


def display_evidence_name(filename):
    if not filename:
        return ""
    parts = filename.split("-", 2)
    return parts[2] if len(parts) == 3 else filename


def create_notification(recipient_email, title, message, link=None):
    if recipient_email:
        db.session.add(
            Notification(
                recipient_email=recipient_email,
                title=title,
                message=message,
                link=link,
            )
        )


def create_role_notifications(role_name, title, message, link=None):
    users = (
        db.session.query(User)
        .join(Role, User.fk_r_id == Role.r_id)
        .filter(Role.rolename == role_name, User.u_is_active.is_(True))
        .all()
    )
    for user in users:
        create_notification(user_contact(user), title, message, link)


def log_audit(entity_type, entity_id, action, details, actor_email=None):
    db.session.add(
        AuditLog(
            entity_type=entity_type,
            entity_id=entity_id,
            action=action,
            actor_email=actor_email or current_user_contact() or "system",
            details=details,
        )
    )


def create_roles():
    roles = ["Admin", "Nurse", "Police", "Public"]
    existing = {role.rolename for role in Role.query.all()}
    for role_name in roles:
        if role_name not in existing:
            db.session.add(Role(rolename=role_name))
    db.session.commit()


def admin_by_default():
    default_admin_phone = normalize_phone(app.config.get("DEFAULT_ADMIN_PHONE", "9999999999"))
    admin_user = User.query.filter(
        (User.u_email == "admin@gmail.com") | (User.u_phone == default_admin_phone)
    ).first()
    if admin_user:
        if not admin_user.u_password or not is_password_hashed(admin_user.u_password):
            admin_user.u_password = generate_password_hash("Admin_45")
        if not normalize_phone(admin_user.u_phone):
            admin_user.u_phone = default_admin_phone
        db.session.commit()
        return
    admin_role_id = role_id_by_name("Admin")
    if not admin_role_id:
        return
    db.session.add(
        User(
            u_email="admin@gmail.com",
            u_password=generate_password_hash("Admin_45"),
            u_phone=default_admin_phone,
            fk_r_id=admin_role_id,
            u_is_active=True,
        )
    )
    db.session.commit()


def generate_tag_number():
    today = date.today().strftime("%Y%m%d")
    latest = (
        DeadBody.query.filter(DeadBody.tag_number.like(f"DB-{today}-%"))
        .order_by(DeadBody.body_id.desc())
        .first()
    )
    if not latest:
        return f"DB-{today}-001"
    try:
        last_seq = int(latest.tag_number.split("-")[-1])
    except ValueError:
        last_seq = 0
    return f"DB-{today}-{last_seq + 1:03d}"


def sync_legacy_schema():
    inspector = db.inspect(db.engine)
    if inspector.has_table("user"):
        user_columns = {column["name"] for column in inspector.get_columns("user")}
        with db.engine.begin() as connection:
            if "u_is_active" not in user_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE user ADD COLUMN u_is_active BOOLEAN NOT NULL DEFAULT 1"
                )
            if "u_phone" not in user_columns:
                connection.exec_driver_sql("ALTER TABLE user ADD COLUMN u_phone VARCHAR(20)")
        if "u_phone" not in user_columns:
            with db.engine.begin() as connection:
                connection.exec_driver_sql(
                    "UPDATE user SET u_phone = '9999999999' WHERE u_email = 'admin@gmail.com' AND (u_phone IS NULL OR u_phone = '')"
                )
    if inspector.has_table("claim_request"):
        claim_columns = {column["name"] for column in inspector.get_columns("claim_request")}
        with db.engine.begin() as connection:
            if "claimant_phone" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN claimant_phone VARCHAR(25) NOT NULL DEFAULT ''"
                )
            if "claimant_relation" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN claimant_relation VARCHAR(80) NOT NULL DEFAULT ''"
                )
            if "claimant_email" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN claimant_email VARCHAR(120) NOT NULL DEFAULT ''"
                )
                connection.exec_driver_sql(
                    "UPDATE claim_request SET claimant_email = '' WHERE claimant_email IS NULL"
                )
            if "submitted_on" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN submitted_on DATE NOT NULL DEFAULT CURRENT_DATE"
                )
            if "status" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'Pending'"
                )
            if "reviewed_by" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN reviewed_by VARCHAR(120)"
                )
            if "review_note" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN review_note VARCHAR(250)"
                )
            if "evidence_note" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN evidence_note VARCHAR(250)"
                )
            if "evidence_file" not in claim_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE claim_request ADD COLUMN evidence_file VARCHAR(255)"
                )


def ensure_seed_data():
    ensure_upload_folder()
    db.create_all()
    sync_legacy_schema()
    create_roles()
    admin_by_default()


def parse_body_form(form):
    data = {
        "gender": normalize_text(form.get("gender")),
        "height": normalize_text(form.get("height")),
        "body_build": normalize_text(form.get("body_build")),
        "complexion": normalize_text(form.get("complexion")),
        "identifying_marks": normalize_text(form.get("marks")),
        "clothing_description": normalize_text(form.get("clothing")),
        "dental_notes": normalize_text(form.get("dental_notes")),
        "found_location": normalize_text(form.get("found_location")),
    }
    if not data["gender"] or not data["found_location"]:
        raise ValueError("Gender and found location are required.")
    data["approx_age"] = parse_optional_int(form.get("age"), "Age", 0, 130)
    data["missing_teeth"] = parse_optional_int(form.get("teeth"), "Missing teeth", 0, 32)
    data["date_found"] = parse_found_date(form.get("date_found"))
    return data


def apply_body_form(record, data):
    for field, value in data.items():
        setattr(record, field, value)


def get_claim_body_ids(body_ids, *, status=None, claimant_email=None):
    if not body_ids:
        return set()
    query = db.session.query(ClaimRequest.body_id).filter(ClaimRequest.body_id.in_(body_ids))
    if status:
        query = query.filter(ClaimRequest.status == status)
    if claimant_email:
        query = query.filter(ClaimRequest.claimant_email == claimant_email)
        query = query.filter(ClaimRequest.status.in_(("Pending", "Approved")))
    return {row[0] for row in query.all()}


def get_body_claim_summary(body_id, claimant_email=None):
    claims = ClaimRequest.query.filter_by(body_id=body_id).order_by(ClaimRequest.claim_id.desc()).all()
    has_pending = any(claim.status == "Pending" for claim in claims)
    user_has_claimed = bool(claimant_email) and any(
        claim.claimant_email == claimant_email and claim.status in {"Pending", "Approved"}
        for claim in claims
    )
    return claims, has_pending, user_has_claimed


@app.route("/")
def home_page():
    return render_template("home.html")


@app.route("/about")
def aboutpage():
    return render_template("aboutuspage.html")


@app.route("/contact")
def contactpage():
    return render_template("contact.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", next_url=normalize_text(request.args.get("next")))

    next_url = normalize_text(request.form.get("next"))
    if next_url and not next_url.startswith("/"):
        next_url = ""
    form_email, form_password = normalize_values(request.form, "u_email", "u_password")
    user = User.query.filter_by(u_email=form_email).first()

    if not user:
        return redirect_with_flash("login", "Invalid email or password.", next=next_url)
    if user.role and user.role.rolename == "Public":
        return redirect_with_flash("login", "Public users do not log in here. Use Claim from Search Bodies.", next=next_url)
    if not user.u_is_active:
        return redirect_with_flash("login", "This account is inactive. Contact an admin.", next=next_url)
    if not verify_user_password(user, form_password):
        return redirect_with_flash("login", "Invalid email or password.", next=next_url)

    login_user(user)
    if next_url and next_url.startswith("/"):
        return redirect(next_url)
    return redirect(url_for("dashboard_page"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    return redirect(url_for("login"))


@app.route("/user-login", defaults={"body_id": None}, methods=["GET", "POST"])
@app.route("/user-login/<int:body_id>", methods=["GET", "POST"])
def user_login(body_id):
    body = DeadBody.query.get(body_id) if body_id is not None else None
    if body_id is not None and not body:
        return redirect_with_flash("search_body", "Selected body record was not found.")
    state = get_claim_otp_state()
    target_body_id = body_id if body_id is not None else 0

    if request.method == "GET":
        return render_template(
            "user_login.html",
            record=body,
            otp_sent_phone=state.get("phone", "") if int(state.get("body_id", 0) or 0) == target_body_id else "",
            otp_length=app.config["OTP_LENGTH"],
        )

    action = normalize_text(request.form.get("action"))
    phone = normalize_phone(request.form.get("u_phone"))

    if action in {"send_otp", "resend_otp"}:
        if not is_valid_indian_phone(phone):
            if body_id is None:
                return redirect_with_flash("user_login", "Enter a valid Indian phone number.")
            return redirect_with_flash("user_login", "Enter a valid Indian phone number.", body_id=body_id)
        try:
            message = start_claim_otp(phone, target_body_id)
        except ValueError as exc:
            if body_id is None:
                return redirect_with_flash("user_login", str(exc))
            return redirect_with_flash("user_login", str(exc), body_id=body_id)
        if body_id is None:
            return redirect_with_flash("user_login", message, "success")
        return redirect_with_flash("user_login", message, "success", body_id=body_id)

    if action == "verify_otp":
        otp_code = normalize_text(request.form.get("otp_code"))
        try:
            verify_claim_otp(phone, body_id if body_id is not None else 0, otp_code)
        except ValueError as exc:
            if body_id is None:
                return redirect_with_flash("user_login", str(exc))
            return redirect_with_flash("user_login", str(exc), body_id=body_id)

        user = User.query.filter_by(u_phone=phone).first()
        if not user or not user.u_is_active:
            clear_claim_otp()
            if body_id is None:
                return redirect_with_flash("user_login", "This account is no longer available.")
            return redirect_with_flash("user_login", "This account is no longer available.", body_id=body_id)

        login_user(user)
        session["public_login_source"] = "claim" if body_id is not None else "home"
        clear_claim_otp()
        if body_id is not None:
            session["pending_claim_body_id"] = body_id
        return redirect(url_for("dashboard_page"))

    if action == "edit_phone":
        clear_claim_otp()
        if body_id is None:
            return redirect(url_for("user_login"))
        return redirect(url_for("user_login", body_id=body_id))

    if body_id is None:
        return redirect_with_flash("user_login", "Invalid action.")
    return redirect_with_flash("user_login", "Invalid action.", body_id=body_id)


@app.route("/dashboard")
def dashboard_page():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    role = user.role.rolename if user.role else None
    mail = user_contact(user)
    pending_claim_target = None
    public_login_source = normalize_text(session.get("public_login_source"))
    show_public_claim_dashboard = role != "Public" or public_login_source == "claim"
    show_recent_bodies = show_public_claim_dashboard
    latest_bodies = DeadBody.query.order_by(DeadBody.body_id.desc()).limit(25).all()
    pending_claims = (
        ClaimRequest.query.filter_by(status="Pending").order_by(ClaimRequest.claim_id.desc()).all()
        if role == "Admin"
        else []
    )
    user_claims = []
    pending_claim_body_ids = set()
    user_claim_body_ids = set()
    alerts = (
        Notification.query.filter_by(recipient_email=mail)
        .order_by(Notification.is_read.asc(), Notification.created_on.desc())
        .limit(10)
        .all()
    )
    unread_alerts = Notification.query.filter_by(recipient_email=mail, is_read=False).count()

    if role == "Public":
        user_claims = (
            ClaimRequest.query.filter_by(claimant_email=mail)
            .order_by(ClaimRequest.claim_id.desc())
            .all()
        )

    if latest_bodies:
        body_ids = [body.body_id for body in latest_bodies]
        pending_claim_body_ids = get_claim_body_ids(body_ids, status="Pending")
        if role == "Public":
            user_claim_body_ids = get_claim_body_ids(body_ids, claimant_email=mail)

    if role == "Public":
        pending_claim_body_id = session.get("pending_claim_body_id")
        if pending_claim_body_id:
            pending_claim_target = DeadBody.query.get(pending_claim_body_id)
            if not pending_claim_target or pending_claim_target.status != "Unclaimed":
                session.pop("pending_claim_body_id", None)
                pending_claim_target = None
            elif pending_claim_target.body_id in pending_claim_body_ids or pending_claim_target.body_id in user_claim_body_ids:
                session.pop("pending_claim_body_id", None)
                pending_claim_target = None

    users = []
    if role == "Admin":
        users = (
            db.session.query(User, Role.rolename)
            .join(Role, User.fk_r_id == Role.r_id)
            .order_by(User.u_id.desc())
            .all()
        )

    recent_audits = []
    if role in {"Admin", "Nurse", "Police"}:
        recent_audits = AuditLog.query.order_by(AuditLog.created_on.desc()).limit(15).all()

    return render_template(
        "dashboard.html",
        role=role,
        mail=mail,
        total_bodies=DeadBody.query.count(),
        unclaimed=DeadBody.query.filter_by(status="Unclaimed").count(),
        claimed=DeadBody.query.filter_by(status="Claimed").count(),
        cremated=DeadBody.query.filter_by(status="Cremated").count(),
        latest_bodies=latest_bodies,
        pending_claims=pending_claims,
        user_claims=user_claims,
        pending_claim_body_ids=pending_claim_body_ids,
        user_claim_body_ids=user_claim_body_ids,
        users=users,
        alerts=alerts,
        unread_alerts=unread_alerts,
        recent_audits=recent_audits,
        pending_claim_target=pending_claim_target,
        show_public_claim_dashboard=show_public_claim_dashboard,
        show_recent_bodies=show_recent_bodies,
    )


@app.route("/alerts/<int:notification_id>/read", methods=["POST"])
def mark_alert_read(notification_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    notification = Notification.query.get_or_404(notification_id)
    if notification.recipient_email != user_contact(user):
        return redirect_with_flash("dashboard_page", "You cannot update this alert.")
    notification.is_read = True
    db.session.commit()
    return redirect(url_for("dashboard_page"))


@app.route("/add_body", methods=["GET", "POST"])
@role_required("Admin", "Nurse", "Police")
def add_body():
    if request.method == "GET":
        return render_template("add_body.html")

    try:
        body_data = parse_body_form(request.form)
    except ValueError as exc:
        return redirect_with_flash("add_body", str(exc))

    record = DeadBody(
        tag_number=generate_tag_number(),
        registered_by=current_user_contact() or "system",
        status="Unclaimed",
        **body_data,
    )
    db.session.add(record)
    db.session.flush()
    log_audit(
        "body",
        record.body_id,
        "body_created",
        f"Registered body {record.tag_number} at {record.found_location}.",
    )
    db.session.commit()
    flash("Body record added successfully.", "success")
    return redirect(url_for("dashboard_page"))


@app.route("/create_user", methods=["POST"])
@role_required("Admin")
def create_user():
    new_email, new_password, role_name = normalize_values(
        request.form, "u_email", "u_password", "role_name"
    )

    if not new_email or not new_password:
        return redirect_with_flash("dashboard_page", "Email and password are required for the new user.")
    if "@" not in new_email or "." not in new_email.split("@")[-1]:
        return redirect_with_flash("dashboard_page", "Enter a valid email for the new user.")
    if len(new_password) < 8:
        return redirect_with_flash("dashboard_page", "New user password must be at least 8 characters.")
    if role_name not in STAFF_ROLES:
        return redirect_with_flash("dashboard_page", "Only Admin/Nurse/Police roles can be created here.")
    if User.query.filter_by(u_email=new_email).first():
        return redirect_with_flash("dashboard_page", "This email already exists.")

    role_id = role_id_by_name(role_name)
    if not role_id:
        return redirect_with_flash("dashboard_page", "Selected role not found in DB.")

    user = User(
        u_email=new_email,
        u_password=generate_password_hash(new_password),
        u_phone=None,
        fk_r_id=role_id,
        u_is_active=True,
    )
    db.session.add(user)
    db.session.flush()
    create_notification(
        new_email,
        "Account created",
        f"Your {role_name} account is ready. Please log in using your email and password.",
        url_for("login"),
    )
    log_audit("user", user.u_id, "user_created", f"Created {role_name} account for {new_email}.")
    db.session.commit()
    return redirect_with_flash("dashboard_page", f"{role_name} user created successfully.", "success")


@app.route("/update_user/<int:user_id>", methods=["POST"])
@role_required("Admin")
def update_user(user_id):
    user = User.query.get_or_404(user_id)
    role_name, reset_password = normalize_values(request.form, "role_name", "u_password")
    role = Role.query.filter_by(rolename=role_name).first()

    if not role:
        return redirect_with_flash("dashboard_page", "Selected role was not found.")
    if reset_password and len(reset_password) < 8:
        return redirect_with_flash("dashboard_page", "Reset password must be at least 8 characters.")

    details = []
    if user.fk_r_id != role.r_id:
        old_role = user.role.rolename if user.role else "Unknown"
        user.fk_r_id = role.r_id
        details.append(f"role {old_role} -> {role_name}")
        create_notification(
            user.u_email,
            "Role updated",
            f"Your account role has been changed to {role_name}.",
            url_for("dashboard_page"),
        )
    if reset_password:
        user.u_password = generate_password_hash(reset_password)
        details.append("password reset")
        create_notification(
            user.u_email,
            "Password reset",
            "Your account password was reset by an admin.",
            url_for("login"),
        )
    if not details:
        return redirect_with_flash("dashboard_page", "No user changes were submitted.")

    log_audit("user", user.u_id, "user_updated", f"Updated {user.u_email}: {', '.join(details)}.")
    db.session.commit()
    return redirect_with_flash("dashboard_page", "User updated successfully.", "success")


@app.route("/toggle_user/<int:user_id>", methods=["POST"])
@role_required("Admin")
def toggle_user(user_id):
    user = User.query.get_or_404(user_id)
    current = current_user()
    if current and current.u_id == user.u_id:
        return redirect_with_flash("dashboard_page", "You cannot deactivate your own account.")

    user.u_is_active = not user.u_is_active
    state = "activated" if user.u_is_active else "deactivated"
    create_notification(
        user_contact(user),
        "Account status changed",
        f"Your account has been {state} by an admin.",
        url_for("login"),
    )
    log_audit("user", user.u_id, "user_status_changed", f"{user_contact(user)} was {state}.")
    db.session.commit()
    return redirect_with_flash("dashboard_page", f"User {state} successfully.", "success")


@app.route("/search_body", methods=["GET"])
def search_body():
    age = normalize_text(request.args.get("age"))
    status = normalize_text(request.args.get("status"))
    teeth = normalize_text(request.args.get("teeth"))
    tag_number = normalize_text(request.args.get("tag_number"))
    found_location = normalize_text(request.args.get("found_location"))
    gender = normalize_text(request.args.get("gender"))
    date_from_raw = normalize_text(request.args.get("date_from"))
    date_to_raw = normalize_text(request.args.get("date_to"))
    marks = normalize_text(request.args.get("marks"))
    claimant_name = normalize_text(request.args.get("claimant_name"))

    query = DeadBody.query
    if age:
        try:
            min_age = parse_optional_int(age, "Age", 0, 130)
            if min_age is not None:
                query = query.filter(DeadBody.approx_age >= min_age)
        except ValueError:
            flash("Invalid age filter ignored.", "error")
    if status:
        if status in BODY_STATUSES:
            query = query.filter_by(status=status)
        else:
            flash("Invalid status filter ignored.", "error")
    if teeth:
        try:
            missing_teeth = parse_optional_int(teeth, "Missing teeth", 0, 32)
            if missing_teeth is not None:
                query = query.filter_by(missing_teeth=missing_teeth)
        except ValueError:
            flash("Invalid missing teeth filter ignored.", "error")
    if tag_number:
        query = query.filter(DeadBody.tag_number.ilike(f"%{tag_number}%"))
    if found_location:
        query = query.filter(DeadBody.found_location.ilike(f"%{found_location}%"))
    if gender:
        if gender in BODY_GENDERS:
            query = query.filter_by(gender=gender)
        else:
            flash("Invalid gender filter ignored.", "error")
    if marks:
        query = query.filter(
            or_(
                DeadBody.identifying_marks.ilike(f"%{marks}%"),
                DeadBody.clothing_description.ilike(f"%{marks}%"),
                DeadBody.dental_notes.ilike(f"%{marks}%"),
            )
        )
    if claimant_name:
        query = query.join(ClaimRequest, isouter=True).filter(
            ClaimRequest.claimant_name.ilike(f"%{claimant_name}%")
        )
    if date_from_raw:
        try:
            query = query.filter(DeadBody.date_found >= date.fromisoformat(date_from_raw))
        except ValueError:
            flash("Invalid from date ignored.", "error")
    if date_to_raw:
        try:
            query = query.filter(DeadBody.date_found <= date.fromisoformat(date_to_raw))
        except ValueError:
            flash("Invalid to date ignored.", "error")

    results = query.distinct().order_by(DeadBody.body_id.desc()).all()
    pending_claim_body_ids = set()
    user_claim_body_ids = set()
    role = current_role_name()

    if results:
        body_ids = [body.body_id for body in results]
        pending_claim_body_ids = get_claim_body_ids(body_ids, status="Pending")
        if role == "Public" and current_user_contact():
            user_claim_body_ids = get_claim_body_ids(
                body_ids,
                claimant_email=current_user_contact(),
            )

    return render_template(
        "search_body.html",
        results=results,
        selected_status=status,
        selected_gender=gender,
        pending_claim_body_ids=pending_claim_body_ids,
        user_claim_body_ids=user_claim_body_ids,
        role=role,
    )


@app.route("/body/<int:body_id>")
def body_detail(body_id):
    record = DeadBody.query.get_or_404(body_id)
    role = current_role_name()
    claims, pending_claim_exists, user_has_claimed = get_body_claim_summary(
        body_id,
        claimant_email=current_user_contact() if role == "Public" else None,
    )
    body_audits = (
        AuditLog.query.filter_by(entity_type="body", entity_id=body_id)
        .order_by(AuditLog.created_on.desc())
        .all()
    )

    return render_template(
        "body_detail.html",
        record=record,
        claims=claims,
        role=role,
        pending_claim_exists=pending_claim_exists,
        user_has_claimed=user_has_claimed,
        body_audits=body_audits,
    )


@app.route("/edit_body/<int:body_id>", methods=["GET", "POST"])
@role_required("Admin")
def edit_body(body_id):
    record = DeadBody.query.get_or_404(body_id)
    if request.method == "GET":
        return render_template("edit_body.html", record=record)

    status, death_certificate = normalize_values(request.form, "status", "death_certificate")
    if status not in BODY_STATUSES:
        return redirect_with_flash("edit_body", "Invalid status value.", body_id=body_id)

    try:
        body_data = parse_body_form(request.form)
    except ValueError as exc:
        return redirect_with_flash("edit_body", str(exc), body_id=body_id)

    previous_status = record.status
    apply_body_form(record, body_data)
    record.status = status
    record.death_certificate = death_certificate
    record.cremation_date = date.today() if status == "Cremated" else None

    log_audit(
        "body",
        record.body_id,
        "body_updated",
        f"Record updated. Status {previous_status} -> {status}.",
    )
    db.session.commit()
    return redirect_with_flash("dashboard_page", "Body record updated successfully.", "success")


@app.route("/claim/<int:body_id>", methods=["GET", "POST"])
def submit_claim(body_id):
    body = DeadBody.query.get_or_404(body_id)
    role = current_role_name()

    if not session.get("u_id"):
        return redirect(url_for("user_login", body_id=body_id))
    if role != "Public":
        return redirect_with_flash("dashboard_page", "Only public users can submit claims.")

    claims, pending_claim_exists, user_has_claimed = get_body_claim_summary(
        body_id,
        claimant_email=current_user_contact(),
    )

    if request.method == "GET":
        return render_template(
            "claim_body.html",
            record=body,
            pending_claim_exists=pending_claim_exists,
            user_has_claimed=user_has_claimed,
        )

    if body.status != "Unclaimed":
        return redirect_with_flash(
            "submit_claim", "Claims can only be submitted for unclaimed records.", body_id=body_id
        )

    claimant_name, claimant_phone, claimant_relation, evidence_note = normalize_values(
        request.form,
        "claimant_name",
        "claimant_phone",
        "claimant_relation",
        "evidence_note",
    )

    if not claimant_name or not claimant_phone or not claimant_relation or not evidence_note:
        return redirect_with_flash(
            "submit_claim",
            "Name, phone, relation, and evidence note are required.",
            body_id=body_id,
        )
    if not is_valid_phone(claimant_phone):
        return redirect_with_flash("submit_claim", "Phone number format is invalid.", body_id=body_id)

    claimant_email = current_user_contact()
    if ClaimRequest.query.filter_by(body_id=body_id, status="Pending").first():
        return redirect_with_flash(
            "submit_claim", "A pending claim already exists for this body.", body_id=body_id
        )
    existing_active_claim = ClaimRequest.query.filter(
        ClaimRequest.body_id == body_id,
        ClaimRequest.claimant_email == claimant_email,
        ClaimRequest.status.in_(("Pending", "Approved")),
    ).first()
    if existing_active_claim:
        return redirect_with_flash(
            "submit_claim", "You have already submitted a claim for this body.", body_id=body_id
        )

    try:
        evidence_file = save_claim_evidence(request.files.get("evidence_file"))
    except ValueError as exc:
        return redirect_with_flash("submit_claim", str(exc), body_id=body_id)

    claim = ClaimRequest(
        body_id=body_id,
        claimant_name=claimant_name,
        claimant_email=claimant_email,
        claimant_phone=claimant_phone,
        claimant_relation=claimant_relation,
        evidence_note=evidence_note,
        evidence_file=evidence_file,
        status="Pending",
    )
    db.session.add(claim)
    db.session.flush()
    session.pop("pending_claim_body_id", None)
    create_role_notifications(
        "Admin",
        "New claim request",
        (
            f"{claimant_name} submitted a claim for {body.tag_number}. "
            f"Phone: {claimant_phone}. Relation: {claimant_relation}. "
            f"Document: {display_evidence_name(evidence_file)}."
        ),
        url_for("body_detail", body_id=body.body_id),
    )
    log_audit(
        "body",
        body.body_id,
        "claim_submitted",
        f"Claim #{claim.claim_id} submitted by {claimant_email}.",
        actor_email=claimant_email,
    )
    db.session.commit()
    return redirect_with_flash("dashboard_page", "Claim submitted successfully.", "success")


@app.route("/review_claim/<int:claim_id>/<decision>", methods=["POST"])
@role_required("Admin")
def review_claim(claim_id, decision):
    claim = ClaimRequest.query.get_or_404(claim_id)
    body = DeadBody.query.get(claim.body_id)

    if decision not in {"approve", "reject"}:
        return redirect_with_flash("dashboard_page", "Invalid review decision.")
    if claim.status != "Pending":
        return redirect_with_flash("dashboard_page", "This claim has already been reviewed.")

    note = normalize_text(request.form.get("review_note"))
    claim.status = "Approved" if decision == "approve" else "Rejected"
    claim.reviewed_by = current_user_contact() or "reviewer"
    claim.review_note = note

    if decision == "approve" and body:
        body.status = "Claimed"
        ClaimRequest.query.filter(
                ClaimRequest.body_id == body.body_id,
                ClaimRequest.claim_id != claim.claim_id,
                ClaimRequest.status == "Pending",
        ).update(
            {
                ClaimRequest.status: "Rejected",
                ClaimRequest.reviewed_by: current_user_contact() or "reviewer",
                ClaimRequest.review_note: f"Automatically rejected after claim #{claim.claim_id} approval.",
            },
            synchronize_session=False,
        )

    create_notification(
        claim.claimant_email,
        "Claim reviewed",
        f"Your claim for {body.tag_number if body else 'the selected body'} was {claim.status.lower()}.",
        url_for("dashboard_page"),
    )
    if body:
        log_audit(
            "body",
            body.body_id,
            f"claim_{claim.status.lower()}",
            f"Claim #{claim.claim_id} was {claim.status.lower()} by {claim.reviewed_by}.",
        )
    db.session.commit()
    return redirect_with_flash("dashboard_page", f"Claim {decision}d.", "success")


@app.route("/mark_cremated/<int:body_id>", methods=["POST"])
@role_required("Admin", "Nurse", "Police")
def mark_cremated(body_id):
    body = DeadBody.query.get_or_404(body_id)
    if body.status != "Cremated":
        body.status = "Cremated"
        body.cremation_date = date.today()
        body.death_certificate = normalize_text(request.form.get("death_certificate"))
        log_audit("body", body.body_id, "body_cremated", f"{body.tag_number} marked cremated.")
        db.session.commit()
        return redirect_with_flash("dashboard_page", "Body status updated to cremated.", "success")
    return redirect_with_flash("dashboard_page", "Body is already marked as cremated.")


@app.route("/claim_evidence/<path:filename>")
@role_required("Admin", "Nurse", "Police")
def claim_evidence(filename):
    return send_from_directory(app.config["CLAIM_EVIDENCE_UPLOAD_FOLDER"], filename, as_attachment=True)


@app.route("/claim_evidence/view/<path:filename>")
@role_required("Admin", "Nurse", "Police")
def view_claim_evidence(filename):
    return send_from_directory(app.config["CLAIM_EVIDENCE_UPLOAD_FOLDER"], filename, as_attachment=False)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home_page"))


with app.app_context():
    ensure_seed_data()


if __name__ == "__main__":
    with app.app_context():
        ensure_seed_data()
    app.run(debug=True)
