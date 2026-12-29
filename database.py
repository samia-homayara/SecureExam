
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE = "secureexam.db"


def connect():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


# ==========================================
# Database Initialization and Migration
# ==========================================

def init_db():

    with sqlite3.connect(DATABASE) as db:

        db.execute("PRAGMA foreign_keys = OFF")
        db.row_factory = sqlite3.Row

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
                    CHECK(role IN ('teacher', 'controller', 'attacker')),
                rsa_n TEXT,
                rsa_e TEXT,
                elgamal_p TEXT,
                elgamal_g TEXT,
                elgamal_y TEXT
            )
        """)

        table_info = db.execute("""
            SELECT sql
            FROM sqlite_master
            WHERE type = 'table' AND name = 'users'
        """).fetchone()

        table_sql = table_info["sql"].lower()

        if "'attacker'" not in table_sql:

            db.execute("""
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL
                        CHECK(role IN ('teacher', 'controller', 'attacker')),
                    rsa_n TEXT,
                    rsa_e TEXT,
                    elgamal_p TEXT,
                    elgamal_g TEXT,
                    elgamal_y TEXT
                )
            """)

            db.execute("""
                INSERT INTO users_new (
                    id, username, password_hash, role,
                    rsa_n, rsa_e,
                    elgamal_p, elgamal_g, elgamal_y
                )
                SELECT
                    id, username, password_hash, role,
                    rsa_n, rsa_e,
                    elgamal_p, elgamal_g, elgamal_y
                FROM users
            """)

            db.execute("DROP TABLE users")

            db.execute("""
                ALTER TABLE users_new RENAME TO users
            """)

        columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        for column in (
            "rsa_n",
            "rsa_e",
            "elgamal_p",
            "elgamal_g",
            "elgamal_y"
        ):

            if column not in columns:
                db.execute(
                    f"ALTER TABLE users ADD COLUMN {column} TEXT"
                )

        db.execute("""
            CREATE TABLE IF NOT EXISTS papers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                teacher_id INTEGER NOT NULL,
                controller_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                encrypted_data BLOB NOT NULL,
                encrypted_aes_key TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                signature_r TEXT NOT NULL,
                signature_s TEXT NOT NULL,
                status TEXT DEFAULT 'Pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (teacher_id) REFERENCES users(id),
                FOREIGN KEY (controller_id) REFERENCES users(id)
            )
        """)

        db.commit()
        db.execute("PRAGMA foreign_keys = ON")


# ==========================================
# User Registration
# ==========================================

def create_user(username, password, role):

    if role not in ("teacher", "controller", "attacker"):
        return False

    try:

        with connect() as db:

            db.execute("""
                INSERT INTO users (
                    username, password_hash, role
                )
                VALUES (?, ?, ?)
            """, (
                username,
                generate_password_hash(password),
                role
            ))

        return True

    except sqlite3.IntegrityError:
        return False


# ==========================================
# User Login Verification
# ==========================================

def verify_user(username, password):

    with connect() as db:

        user = db.execute("""
            SELECT *
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

    if user and check_password_hash(
        user["password_hash"], password
    ):
        return dict(user)

    return None


# ==========================================
# Get User
# ==========================================

def get_user(user_id):

    with connect() as db:

        user = db.execute("""
            SELECT *
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    return dict(user) if user else None


# ==========================================
# Get All Controllers
# ==========================================

def get_all_controllers():

    with connect() as db:

        controllers = db.execute("""
            SELECT id, username
            FROM users
            WHERE role = 'controller'
        """).fetchall()

    return [dict(controller) for controller in controllers]


# ==========================================
# Save Public Keys
# ==========================================

def save_public_keys(
    user_id,
    rsa_public_key,
    elgamal_public_key=None
):

    n, e = rsa_public_key

    with connect() as db:

        if elgamal_public_key:

            p, g, y = elgamal_public_key

            db.execute("""
                UPDATE users
                SET rsa_n = ?,
                    rsa_e = ?,
                    elgamal_p = ?,
                    elgamal_g = ?,
                    elgamal_y = ?
                WHERE id = ?
            """, (
                str(n), str(e), str(p),
                str(g), str(y), user_id
            ))

        else:

            db.execute("""
                UPDATE users
                SET rsa_n = ?,
                    rsa_e = ?
                WHERE id = ?
            """, (str(n), str(e), user_id))


# ==========================================
# Get Controller RSA Public Key
# ==========================================

def get_controller_public_key(controller_id):

    with connect() as db:

        user = db.execute("""
            SELECT rsa_n, rsa_e
            FROM users
            WHERE id = ? AND role = 'controller'
        """, (controller_id,)).fetchone()

    if not user or not user["rsa_n"] or not user["rsa_e"]:
        return None

    return int(user["rsa_n"]), int(user["rsa_e"])


# ==========================================
# Get Teacher ElGamal Public Key
# ==========================================

def get_teacher_public_key(teacher_id):

    with connect() as db:

        user = db.execute("""
            SELECT elgamal_p, elgamal_g, elgamal_y
            FROM users
            WHERE id = ? AND role = 'teacher'
        """, (teacher_id,)).fetchone()

    if not user or not user["elgamal_p"]:
        return None

    return (
        int(user["elgamal_p"]),
        int(user["elgamal_g"]),
        int(user["elgamal_y"])
    )


# ==========================================
# Save Encrypted Exam Paper
# ==========================================

def save_paper(
    teacher_id,
    controller_id,
    filename,
    encrypted_data,
    encrypted_aes_key,
    file_hash,
    signature_r,
    signature_s
):

    with connect() as db:

        db.execute("""
            INSERT INTO papers (
                teacher_id,
                controller_id,
                filename,
                encrypted_data,
                encrypted_aes_key,
                file_hash,
                signature_r,
                signature_s
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            teacher_id,
            controller_id,
            filename,
            encrypted_data,
            encrypted_aes_key,
            file_hash,
            str(signature_r),
            str(signature_s)
        ))


# ==========================================
# Get Controller's Received Papers
# ==========================================

def get_controller_papers(controller_id):

    with connect() as db:

        papers = db.execute("""
            SELECT
                papers.id,
                papers.filename,
                papers.status,
                papers.created_at,
                users.username AS teacher_name
            FROM papers
            JOIN users ON papers.teacher_id = users.id
            WHERE papers.controller_id = ?
            ORDER BY papers.id DESC
        """, (controller_id,)).fetchall()

    return [dict(paper) for paper in papers]


# ==========================================
# Get Specific Paper for Controller
# ==========================================

def get_paper_for_controller(paper_id, controller_id):

    with connect() as db:

        paper = db.execute("""
            SELECT *
            FROM papers
            WHERE id = ? AND controller_id = ?
        """, (paper_id, controller_id)).fetchone()

    return dict(paper) if paper else None


# ==========================================
# Update Paper Status
# ==========================================

def update_paper_status(
    paper_id,
    controller_id,
    status
):

    with connect() as db:

        db.execute("""
            UPDATE papers
            SET status = ?
            WHERE id = ? AND controller_id = ?
        """, (status, paper_id, controller_id))


# ==========================================
# Attacker: Read-Only Encrypted Information
# ==========================================

def get_attacker_paper_list():

    with connect() as db:

        papers = db.execute("""
            SELECT
                papers.id,
                papers.filename,
                papers.status,
                papers.created_at,

                teacher.username AS teacher_name,
                controller.username AS controller_name,

                hex(substr(papers.encrypted_data, 1, 64))
                    AS encrypted_preview,

                length(papers.encrypted_data)
                    AS encrypted_size,

                papers.encrypted_aes_key,

                controller.rsa_n AS controller_rsa_n,
                controller.rsa_e AS controller_rsa_e

            FROM papers

            JOIN users AS teacher
                ON papers.teacher_id = teacher.id

            JOIN users AS controller
                ON papers.controller_id = controller.id

            ORDER BY papers.id DESC
        """).fetchall()

    results = []

    for paper in papers:

        item = dict(paper)

        modulus = item.get("controller_rsa_n")

        if modulus:
            item["controller_key_bits"] = int(modulus).bit_length()
        else:
            item["controller_key_bits"] = None

        results.append(item)

    return results
