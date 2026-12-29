
import json
from pathlib import Path
from functools import wraps
from io import BytesIO

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, send_file
)

from werkzeug.utils import secure_filename

from database import (
    init_db,
    create_user,
    verify_user,
    get_user,
    get_all_controllers,
    get_controller_public_key,
    save_paper,
    get_controller_papers,
    get_paper_for_controller,
    update_paper_status,
    get_teacher_public_key,
    get_attacker_paper_list
)

from crypto.aes import (
    generate_aes_key,
    calculate_hash,
    encrypt_file,
    decrypt_file
)

from crypto.rsa import (
    rsa_encrypt_bytes,
    rsa_decrypt_bytes_crt
)

from crypto.elgamal import (
    sign_hash,
    verify_signature
)

from crypto.attacker_demo import weak_rsa_demo


# ==========================================
# Flask Application
# ==========================================

app = Flask(__name__)

app.config["SECRET_KEY"] = "replace-with-a-random-secret-before-submission"
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

init_db()

BASE_DIR = Path(__file__).resolve().parent


# ==========================================
# Login Protection
# ==========================================

def login_required(view):

    @wraps(view)
    def wrapped(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


# ==========================================
# Role Protection
# ==========================================

def role_required(*roles):

    def decorator(view):

        @wraps(view)
        def wrapped(*args, **kwargs):

            if "user_id" not in session:
                flash("Please log in first.", "warning")
                return redirect(url_for("login"))

            user = get_user(session["user_id"])

            if not user or user["role"] not in roles:
                flash(
                    "You do not have permission to view this page.",
                    "danger"
                )
                return redirect(url_for("dashboard"))

            return view(*args, **kwargs)

        return wrapped

    return decorator


# ==========================================
# Home Page
# ==========================================

@app.route("/")
def index():

    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    return render_template("index.html")


# ==========================================
# User Registration
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")

        if not username or len(password) < 8:

            flash(
                "Enter a username and a password of at least 8 characters.",
                "danger"
            )

        elif role not in ("teacher", "controller", "attacker"):

            flash("Choose a valid role.", "danger")

        elif not create_user(username, password, role):

            flash(
                "That username is already registered.",
                "danger"
            )

        else:

            flash(
                "Account created successfully. Please log in.",
                "success"
            )

            return redirect(url_for("login"))

    return render_template("register.html")


# ==========================================
# User Login
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        user = verify_user(
            request.form.get("username", "").strip(),
            request.form.get("password", "")
        )

        if user:

            session.clear()
            session["user_id"] = user["id"]

            flash("Welcome to SecureExam.", "success")

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


# ==========================================
# Logout
# ==========================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("index"))


# ==========================================
# Dashboard Redirection
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    user = get_user(session["user_id"])

    if not user:
        session.clear()
        return redirect(url_for("login"))

    if user["role"] == "teacher":
        return redirect(url_for("teacher"))

    elif user["role"] == "controller":
        return redirect(url_for("controller"))

    elif user["role"] == "attacker":
        return redirect(url_for("attacker"))

    session.clear()
    return redirect(url_for("login"))


# ==========================================
# Teacher Dashboard
# ==========================================

@app.route("/teacher")
@role_required("teacher")
def teacher():

    return render_template(
        "teacher.html",
        user=get_user(session["user_id"]),
        controllers=get_all_controllers()
    )


# ==========================================
# Upload and Encrypt Exam Paper
# ==========================================

@app.route("/upload", methods=["POST"])
@role_required("teacher")
def upload_paper():

    user = get_user(session["user_id"])

    if "paper" not in request.files:
        flash("Please select an exam paper.", "danger")
        return redirect(url_for("teacher"))

    paper = request.files["paper"]

    if not paper.filename:
        flash("No file selected.", "danger")
        return redirect(url_for("teacher"))

    if not paper.filename.lower().endswith(
        (".pdf", ".docx", ".txt")
    ):
        flash(
            "Only PDF, DOCX and TXT files are allowed.",
            "danger"
        )
        return redirect(url_for("teacher"))

    controller_id = request.form.get("receiver", type=int)

    if not controller_id:
        flash("Please select an Exam Controller.", "danger")
        return redirect(url_for("teacher"))

    controller_public_key = get_controller_public_key(
        controller_id
    )

    if not controller_public_key:
        flash("Controller public key is missing.", "danger")
        return redirect(url_for("teacher"))

    key_filename = (
        secure_filename(user["username"])
        + "_private_keys.json"
    )

    key_path = BASE_DIR / key_filename

    if not key_path.exists():
        flash("Teacher private key file was not found.", "danger")
        return redirect(url_for("teacher"))

    try:

        with open(key_path, "r") as key_file:
            private_data = json.load(key_file)

        elgamal_private = int(
            private_data["elgamal_private"]
        )

        paper_data = paper.read()

        if not paper_data:
            flash("The selected paper is empty.", "danger")
            return redirect(url_for("teacher"))

        file_hash = calculate_hash(paper_data)

        teacher_public_key = get_teacher_public_key(
            user["id"]
        )

        if not teacher_public_key:
            flash("Teacher public key is missing.", "danger")
            return redirect(url_for("teacher"))

        p, g, y = teacher_public_key

        signature_r, signature_s = sign_hash(
            file_hash,
            p,
            g,
            elgamal_private
        )

        aes_key = generate_aes_key()

        encrypted_data = encrypt_file(
            paper_data,
            aes_key
        )

        encrypted_aes_key = rsa_encrypt_bytes(
            aes_key,
            controller_public_key
        )

        save_paper(
            user["id"],
            controller_id,
            secure_filename(paper.filename),
            encrypted_data,
            str(encrypted_aes_key),
            file_hash,
            signature_r,
            signature_s
        )

        flash(
            "Exam paper encrypted, signed and submitted successfully.",
            "success"
        )

    except Exception:

        app.logger.exception("Paper upload failed")

        flash(
            "Paper processing failed. Check the application terminal.",
            "danger"
        )

    return redirect(url_for("teacher"))


# ==========================================
# Controller Dashboard
# ==========================================

@app.route("/controller")
@role_required("controller")
def controller():

    user = get_user(session["user_id"])

    papers = get_controller_papers(user["id"])

    return render_template(
        "controller.html",
        user=user,
        papers=papers
    )


# ==========================================
# Attacker Dashboard
# ==========================================

@app.route("/attacker")
@role_required("attacker")
def attacker():

    user = get_user(session["user_id"])

    papers = get_attacker_paper_list()

    result = weak_rsa_demo()

    return render_template(
        "attacker.html",
        user=user,
        papers=papers,
        result=result
    )


# ==========================================
# Attacker Demonstration Button
# ==========================================

@app.route("/attacker/demo", methods=["POST"])
@role_required("attacker")
def attacker_demo():

    user = get_user(session["user_id"])
    papers = get_attacker_paper_list()

    result = weak_rsa_demo()

    return render_template(
        "attacker.html",
        user=user,
        papers=papers,
        result=result
    )


# ==========================================
# Decrypt and Verify Exam Paper
# ==========================================

@app.route(
    "/controller/paper/<int:paper_id>/verify",
    methods=["POST"]
)
@role_required("controller")
def verify_paper(paper_id):

    user = get_user(session["user_id"])

    paper = get_paper_for_controller(
        paper_id,
        user["id"]
    )

    if not paper:
        flash("Paper not found.", "danger")
        return redirect(url_for("controller"))

    try:

        key_filename = (
            secure_filename(user["username"])
            + "_private_keys.json"
        )

        key_path = BASE_DIR / key_filename

        if not key_path.exists():
            raise ValueError(
                "Controller private key file not found."
            )

        with open(key_path, "r") as key_file:
            private_data = json.load(key_file)

        rsa_private = (
            int(private_data["rsa_private"]["d"]),
            int(private_data["rsa_private"]["p"]),
            int(private_data["rsa_private"]["q"])
        )

        encrypted_aes_key = int(
            paper["encrypted_aes_key"]
        )

        aes_key = rsa_decrypt_bytes_crt(
            encrypted_aes_key,
            rsa_private
        )

        decrypted_data = decrypt_file(
            paper["encrypted_data"],
            aes_key
        )

        calculated_hash = calculate_hash(
            decrypted_data
        )

        hash_valid = (
            calculated_hash == paper["file_hash"]
        )

        teacher_public_key = get_teacher_public_key(
            paper["teacher_id"]
        )

        if not teacher_public_key:
            raise ValueError("Teacher public key not found.")

        p, g, y = teacher_public_key

        signature = (
            int(paper["signature_r"]),
            int(paper["signature_s"])
        )

        signature_valid = verify_signature(
            calculated_hash,
            signature,
            p,
            g,
            y
        )

        if hash_valid and signature_valid:

            update_paper_status(
                paper_id,
                user["id"],
                "Verified"
            )

            flash("Paper verified successfully.", "success")

            return send_file(
                BytesIO(decrypted_data),
                mimetype="application/octet-stream",
                as_attachment=True,
                download_name=paper["filename"]
            )

        update_paper_status(
            paper_id,
            user["id"],
            "Tampered"
        )

        flash(
            "Verification failed. Paper marked as Tampered.",
            "danger"
        )

    except Exception:

        app.logger.exception("Paper verification failed")

        update_paper_status(
            paper_id,
            user["id"],
            "Tampered"
        )

        flash(
            "Decryption or verification failed. Paper marked as Tampered.",
            "danger"
        )

    return redirect(url_for("controller"))


# ==========================================
# Run Application
# ==========================================

if __name__ == "__main__":

    app.run(debug=True)
