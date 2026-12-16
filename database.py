import base64
import binascii
import datetime
import os
import re
import hashlib
import hmac
import secrets
from pathlib import Path
from zoneinfo import ZoneInfo
from dotenv import load_dotenv
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, func, or_, text
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy.pool import NullPool, QueuePool

BASE_DIR = Path(__file__).resolve().parent
LOCAL_TRIAL = os.getenv('LOCAL_TRIAL') == '1'
if LOCAL_TRIAL:
    if os.getenv('VERCEL'):
        raise RuntimeError('Mode trial lokal tidak boleh dijalankan di Vercel.')
    load_dotenv(BASE_DIR / '.env.local', override=True)
    os.environ['DATABASE_URL'] = f"sqlite:///{(BASE_DIR / 'trial_local.db').as_posix()}"
    # Trial tidak boleh membaca/menulis Sheets produksi.
    for key in ('APPS_SCRIPT_URL', 'SYNC_API_KEY', 'GOOGLE_SHEET_URL'):
        os.environ[key] = ''
else:
    load_dotenv(BASE_DIR / '.env')
IS_CLOUD = bool(os.getenv('VERCEL'))
DATABASE_URL = os.getenv('DATABASE_URL', '').strip()
if not DATABASE_URL:
    if IS_CLOUD:
        raise RuntimeError('DATABASE_URL PostgreSQL wajib diisi pada Vercel.')
    DATABASE_URL = f"sqlite:///{(BASE_DIR / 'tracking_stok.db').as_posix()}"
if DATABASE_URL.startswith('postgres://'):
    DATABASE_URL = DATABASE_URL.replace('postgres://', 'postgresql+psycopg://', 1)
elif DATABASE_URL.startswith('postgresql://'):
    DATABASE_URL = DATABASE_URL.replace('postgresql://', 'postgresql+psycopg://', 1)
IS_POSTGRES = DATABASE_URL.startswith('postgresql')
if IS_CLOUD and not IS_POSTGRES:
    raise RuntimeError('Vercel memerlukan PostgreSQL persisten, bukan SQLite lokal.')
pool_options = dict(poolclass=QueuePool, pool_size=2, max_overflow=3,
                    pool_timeout=15, pool_recycle=300, pool_use_lifo=True) if IS_POSTGRES else dict(poolclass=NullPool)
engine = create_engine(DATABASE_URL, pool_pre_ping=True, **pool_options,
                       connect_args={'connect_timeout':15, 'prepare_threshold':None} if IS_POSTGRES else {'check_same_thread':False, 'timeout':30})
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
Base = declarative_base()
PRIMARY_ADMIN = os.getenv('INITIAL_ADMIN_USERNAME', '').strip()

def now():
    return datetime.datetime.now(ZoneInfo('Asia/Jakarta')).replace(tzinfo=None)

def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 600000).hex()
    return f'pbkdf2_sha256$600000${salt}${digest}'

def verify_password(password, stored):
    try:
        algorithm, iterations, salt, expected = stored.split('$')
        if algorithm != 'pbkdf2_sha256' or int(iterations) != 600000:
            return False
        actual = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), int(iterations)).hex()
        return hmac.compare_digest(actual, expected)
    except (AttributeError, ValueError):
        return False

def _password_view_key():
    secret = os.getenv('SESSION_SECRET', '')
    if len(secret) < 32:
        return None
    return hashlib.sha256(('password-view:' + secret).encode()).digest()

def encrypt_password_view(password):
    """Simpan salinan password yang bisa dibuka admin tanpa menulis plaintext."""
    if not password:
        return ''
    key = _password_view_key()
    if key is None:
        return ''
    nonce = secrets.token_bytes(16)
    plaintext = password.encode('utf-8')
    stream = bytearray()
    counter = 0
    while len(stream) < len(plaintext):
        stream.extend(hashlib.sha256(
            key + nonce + counter.to_bytes(4, 'big')
        ).digest())
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return 'v1:' + base64.urlsafe_b64encode(
        nonce + tag + ciphertext
    ).decode('ascii')

def decrypt_password_view(token):
    if not token or not token.startswith('v1:'):
        return ''
    key = _password_view_key()
    if key is None:
        return ''
    try:
        raw = base64.urlsafe_b64decode(token[3:].encode('ascii'))
        if len(raw) < 48:
            return ''
        nonce, tag, ciphertext = raw[:16], raw[16:48], raw[48:]
        expected = hmac.new(
            key, nonce + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected):
            return ''
        stream = bytearray()
        counter = 0
        while len(stream) < len(ciphertext):
            stream.extend(hashlib.sha256(
                key + nonce + counter.to_bytes(4, 'big')
            ).digest())
            counter += 1
        return bytes(
            a ^ b for a, b in zip(ciphertext, stream)
        ).decode('utf-8')
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return ''

def lock_writes(session):
    if IS_POSTGRES:
        session.execute(text('SELECT pg_advisory_xact_lock(530051)'))
    else:
        session.execute(text('BEGIN IMMEDIATE'))

class Sarana(Base):
    __tablename__ = 'master_sarana'
    ID_Sarana = Column(String, primary_key=True)
    Nama_Sarana = Column(String)
    No_Sarana = Column(String)
    Type_Sarana = Column(String(100), default='', nullable=False)
    Vendor = Column(String, default='-')
    Status_Saat_Ini = Column(String, default='AT_API')
    Customer = Column(String(100), default='', nullable=False)
    Last_Scan_At = Column(DateTime, nullable=True)
    API_Received_At = Column(DateTime, nullable=True)

class LogScan(Base):
    __tablename__ = 'log_scan'
    id = Column(Integer, primary_key=True, autoincrement=True)
    ID_Sarana = Column(String)
    Alur_Scan = Column(String)
    Vendor = Column(String, default='-')
    Waktu_Scan = Column(DateTime, default=now)
    Customer = Column(String(100), default='', nullable=False)

class RepairType(Base):
    __tablename__ = 'repair_types'

    name = Column(String(100), primary_key=True)
    unit = Column(String(20), default='Pcs', nullable=False)
    active = Column(Integer, default=1, nullable=False)
    created_at = Column(DateTime, default=now)

class RepairLog(Base):
    __tablename__ = 'repair_logs'

    id = Column(Integer, primary_key=True, autoincrement=True)
    ID_Sarana = Column(String, nullable=False, index=True)
    Jenis_Repair = Column(Text, nullable=False)
    Repair_Detail = Column(Text, default='{}', nullable=False)
    PIC = Column(String(100), nullable=False)
    Nama_Sarana = Column(String(150), nullable=False)
    Type_Sarana = Column(String(100), default='', nullable=False)
    Waktu_Scan = Column(DateTime, default=now, nullable=False, index=True)

class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String, unique=True, index=True)
    password = Column(String)
    password_view = Column(Text, default='', nullable=False)
    role = Column(String)
    nama_lengkap = Column(String)
    npk = Column(String)
    jabatan = Column(String)
    scan_permissions = Column(Text, default='[]', nullable=False)
    vendor_scope = Column(String(100), default='', nullable=False)

class UnloadingGroup(Base):
    __tablename__ = 'unloading_groups'
    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(10), default='vendor', nullable=False, index=True)
    actor = Column(String, nullable=False, index=True)
    vendor = Column(String, nullable=False)
    customer = Column(String(100), default='', nullable=False)
    part = Column(String, nullable=False)
    snapshot = Column(Text, nullable=False)
    state = Column(String, default='open', nullable=False, index=True)
    created_at = Column(DateTime, default=now)
    closed_at = Column(DateTime, nullable=True)

class AccountAudit(Base):
    __tablename__ = 'account_audit'
    id = Column(Integer, primary_key=True, autoincrement=True)
    actor = Column(String, nullable=False)
    target_username = Column(String, nullable=False)
    event = Column(String, nullable=False)
    created_at = Column(DateTime, default=now)

class VendorRecord(Base):
    __tablename__ = "vendors"

    name = Column(String(100), primary_key=True)
    created_at = Column(DateTime, default=now)

class DeletedVendor(Base):
    __tablename__ = "deleted_vendors"

    name = Column(String(100), primary_key=True)
    deleted_at = Column(DateTime, default=now)    

class SyncJob(Base):
    __tablename__ = 'sync_jobs'
    id = Column(Integer, primary_key=True, autoincrement=True)
    payload = Column(Text, nullable=False)
    state = Column(String, default='pending', nullable=False)
    error = Column(String, default='')
    created_at = Column(DateTime, default=now)
    sent_at = Column(DateTime, nullable=True)

class LoginAttempt(Base):
    __tablename__ = 'login_attempts'
    key = Column(String, primary_key=True)
    count = Column(Integer, default=0)
    window_start = Column(DateTime, default=now)

class CustomerRecord(Base):
    __tablename__ = 'customers'

    name = Column(String(100), primary_key=True)
    active = Column(Integer, default=1, nullable=False)
    created_at = Column(DateTime, default=now)


def backfill_api_received_at(connection):
    """Isi API_Received_At lama dari log kedatangan PT API yang tersedia."""
    with Session(bind=connection) as session:
        missing_units = (
            session.query(Sarana.ID_Sarana)
            .filter(Sarana.API_Received_At.is_(None))
            .subquery()
        )

        latest = {
            unit_id: received_at
            for unit_id, received_at in (
                session.query(
                    LogScan.ID_Sarana,
                    func.max(LogScan.Waktu_Scan),
                )
                .join(
                    missing_units,
                    LogScan.ID_Sarana == missing_units.c.ID_Sarana,
                )
                .filter(or_(
                    LogScan.Alur_Scan.startswith('TAMBAH STOK'),
                    LogScan.Alur_Scan.contains('In Truck → PT API In'),
                    LogScan.Alur_Scan.contains('Customer → PT API In'),
                ))
                .group_by(LogScan.ID_Sarana)
                .all()
            )
            if received_at is not None
        }

        if not latest:
            return

        for unit in session.query(Sarana).filter(
            Sarana.API_Received_At.is_(None)
        ):
            received_at = latest.get(unit.ID_Sarana)

            if received_at is not None:
                unit.API_Received_At = received_at

        session.flush()


def migrate_tracking_v2(connection):
    from sqlalchemy import inspect

    additions = {
        'master_sarana': {
            'Customer': "VARCHAR(100) NOT NULL DEFAULT ''",
            'Last_Scan_At': 'TIMESTAMP NULL',
            'API_Received_At': 'TIMESTAMP NULL',
            'Type_Sarana': "VARCHAR(20) NOT NULL DEFAULT 'BOX'",
        },
        'repair_types': {
            'unit': "VARCHAR(20) NOT NULL DEFAULT 'Pcs'",
        },
        'repair_logs': {
            'Repair_Detail': "TEXT NOT NULL DEFAULT '{}'",
        },
        'log_scan': {
            'Customer': "VARCHAR(100) NOT NULL DEFAULT ''",
        },
        'users': {
            'scan_permissions': "TEXT NOT NULL DEFAULT '[]'",
            'vendor_scope': "VARCHAR(100) NOT NULL DEFAULT ''",
            'password_view': "TEXT NOT NULL DEFAULT ''",
        },
        'unloading_groups': {
            'kind': "VARCHAR(10) NOT NULL DEFAULT 'vendor'",
            'customer': "VARCHAR(100) NOT NULL DEFAULT ''",
        },
    }

    added = set()

    for table, columns in additions.items():
        existing = {
            column['name']
            for column in inspect(connection).get_columns(table)
        }

        for name, definition in columns.items():
            if name not in existing:
                connection.execute(text(
                    f'ALTER TABLE "{table}" '
                    f'ADD COLUMN "{name}" {definition}'
                ))
                added.add((table, name))

    # Isi waktu lama dari riwayat yang memang dapat dikenali.
    # Tidak membuat tanggal perkiraan jika riwayatnya tidak tersedia.
    if ('master_sarana', 'Last_Scan_At') in added:
        scan_prefixes = (
            'PT API Out',
            'In Truck → Vendor In',
            'Vendor Out',
            'In Truck → PT API In',
            'RECOVERY (',
        )

        with Session(bind=connection) as session:
            units = {
                unit.ID_Sarana: unit
                for unit in session.query(Sarana)
            }

            events = session.query(LogScan).order_by(
                LogScan.Waktu_Scan,
                LogScan.id,
            )

            for event in events:
                unit = units.get(event.ID_Sarana)

                if not unit or not event.Waktu_Scan:
                    continue

                label = event.Alur_Scan or ''

                if label.startswith(scan_prefixes):
                    unit.Last_Scan_At = event.Waktu_Scan

            session.flush()

    backfill_api_received_at(connection)

    # Data lama belum memiliki tipe. ID/nama dengan pola kereta atau trolley
    # diidentifikasi sebagai KERETA, sisanya tetap BOX.
    if ('master_sarana', 'Type_Sarana') in added:
        with Session(bind=connection) as session:
            for unit in session.query(Sarana):
                identity = f'{unit.ID_Sarana or ""} {unit.Nama_Sarana or ""}'.upper()
                unit.Type_Sarana = (
                    'KERETA'
                    if any(token in identity for token in ('KERETA', 'TROLLEY', '-KR-'))
                    else 'BOX'
                )
            session.flush()

    if IS_POSTGRES:
        connection.execute(text(
            'ALTER TABLE "master_sarana" ALTER COLUMN "Type_Sarana" TYPE VARCHAR(100)'
        ))
        connection.execute(text(
            'ALTER TABLE "repair_logs" ALTER COLUMN "Type_Sarana" TYPE VARCHAR(100)'
        ))

    repair_catalog = (
        ('Plastik Vinyl', 'Meter'), ('Corrugated', 'Lbr'),
        ('Sekat', 'Pcs'), ('Connecting Depan', 'Pcs'),
        ('Connecting Belakang', 'Pcs'), ('Mangkok', 'Pcs'),
        ('Besi Hollow', 'Meter'), ('Rangka', 'Pcs'),
        ('Double Tape', 'Pcs'), ('Selang', 'Meter'),
        ('Evafoam', 'Meter'), ('Tirai', 'Meter'), ('Cat', 'Meter'),
        ('Stopper', 'Pcs'), ('Roda', 'Pcs'), ('Engsel', 'Pcs'),
        ('Tali Karet', 'Pcs'),
    )
    if ('repair_types', 'unit') in added:
        with Session(bind=connection) as session:
            catalog_names = {name for name, _ in repair_catalog}
            for item in session.query(RepairType):
                if item.name not in catalog_names:
                    item.active = 0
            for name, unit in repair_catalog:
                item = session.get(RepairType, name)
                if item:
                    item.unit = unit
                    item.active = 1
                else:
                    session.add(RepairType(name=name, unit=unit))
            session.flush()

def init_db():
    # Lock PostgreSQL juga melindungi inisialisasi beberapa cold start sekaligus.
    with engine.begin() as connection:
        if IS_POSTGRES:
            connection.execute(text('SELECT pg_advisory_xact_lock(530050)'))
        Base.metadata.create_all(connection)
        migrate_tracking_v2(connection)
        with Session(bind=connection) as session:
            password = os.getenv('INITIAL_ADMIN_PASSWORD', '')
            # Database awal harus baru; akun SQLite lama tidak diimpor diam-diam.
            if not session.query(User).first():
                if not re.fullmatch(r'[A-Za-z0-9_.-]{3,50}', PRIMARY_ADMIN) or not 8 <= len(password) <= 256:
                    raise RuntimeError('Isi INITIAL_ADMIN_USERNAME dan INITIAL_ADMIN_PASSWORD minimal 8 karakter.')
                session.add(User(
                    username=PRIMARY_ADMIN,
                    password=hash_password(password),
                    password_view=encrypt_password_view(password),
                    role='admin',
                    nama_lengkap=os.getenv('INITIAL_ADMIN_NAME', 'Administrator'),
                    npk='',
                    jabatan='Administrator',
                ))
                session.flush()
            else:
                admin = session.query(User).filter_by(
                    username=PRIMARY_ADMIN
                ).first()
                if (
                    admin
                    and password
                    and verify_password(password, admin.password)
                    and not decrypt_password_view(admin.password_view)
                ):
                    admin.password_view = encrypt_password_view(password)
                    session.flush()

            if not session.query(RepairType).first():
                for name, unit in (
                    ('Plastik Vinyl', 'Meter'), ('Corrugated', 'Lbr'),
                    ('Sekat', 'Pcs'), ('Connecting Depan', 'Pcs'),
                    ('Connecting Belakang', 'Pcs'), ('Mangkok', 'Pcs'),
                    ('Besi Hollow', 'Meter'), ('Rangka', 'Pcs'),
                    ('Double Tape', 'Pcs'), ('Selang', 'Meter'),
                    ('Evafoam', 'Meter'), ('Tirai', 'Meter'), ('Cat', 'Meter'),
                    ('Stopper', 'Pcs'), ('Roda', 'Pcs'), ('Engsel', 'Pcs'),
                    ('Tali Karet', 'Pcs'),
                ):
                    session.add(RepairType(name=name, unit=unit))
                session.flush()
