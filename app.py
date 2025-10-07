import os
import sqlite3
import smtplib
import random
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, send_from_directory
from werkzeug.utils import secure_filename
from flask import request
from collections import defaultdict
from datetime import datetime

def send_otp_email(to_email, otp):
    sender_email = "howzat.dipanjan@gmail.com"
    sender_password = "dbtb rwcq xnyn njco"  

    subject = "Password Reset OTP"
    body = f"Your OTP is: {otp}. It expires in 10 minutes."

    message = f"Subject: {subject}\n\n{body}"

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
            smtp.login(sender_email, sender_password)
            smtp.sendmail(sender_email, to_email, message)
        print("OTP email sent.")
    except Exception as e:
        print("Email send failed:", e)


app = Flask(__name__)
app.secret_key = os.urandom(24)

app.config["UPLOAD_FOLDER"] = "uploads"

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)


def get_db_connection():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn

def is_master_admin():
    return session.get("user_type") == 1

def is_group_admin():
    return session.get("user_type") == 2

def is_generic_user():
    return session.get("user_type") == 0

@app.route("/")
def home():
    with get_db_connection() as conn:
        notices = conn.execute("SELECT * FROM files WHERE tags = 'notice'").fetchall()
        advertisements = conn.execute("SELECT * FROM files WHERE tags = 'advertisement'").fetchall()
        images = conn.execute("SELECT * FROM homepage_images").fetchall()

    return render_template("home.html",
        notices=notices,
        advertisements=advertisements,
        images=images,
        user_type=session.get("user_type"),
        user_name=session.get("user_name")
    )

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form["full_name"]
        email = request.form["email"]
        dob = request.form["dob"]
        city = request.form["city"]
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]
        
        profile_pic_file = request.files.get("profile_pic")

        if password != confirm_password:
            flash("Passwords do not match!", "error")
            return redirect(url_for("register"))

        if profile_pic_file and profile_pic_file.filename != "":
            filename = secure_filename(profile_pic_file.filename)
            profile_pic_path = filename
            profile_pic_file.save(os.path.join(app.config["IMAGE_UPLOAD"], filename))
        else:
            profile_pic_path = None

        with get_db_connection() as conn:
            try:
                conn.execute(
                    "INSERT INTO users (full_name, email, dob, city, password, is_verified, user_role) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (full_name, email, dob, city, password, 0, 0)
                )
                conn.commit()
                flash("Registration successful! Wait for admin approval.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Email already registered!", "error")
                return redirect(url_for("register"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        with get_db_connection() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE email = ? AND password = ?",
                (email, password)
            ).fetchone()

        if user:
            if user["user_role"] == 0 and not user["is_verified"]:
                flash("Account not verified by admin.", "error")
                return redirect(url_for("login"))

            session["user_id"] = user["id"]
            session["user_name"] = user["full_name"]
            session["user_type"] = user["user_role"]
            session["group_field"] = user["group_field"]

            try:
                with get_db_connection() as conn:
                    conn.execute(
                        "INSERT INTO logs (ip, method, status_code, timestamp, username, event_type, page) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            request.remote_addr,
                            "POST",
                            200,
                            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            user["full_name"],
                            "login",
                            "Login Page"
                        )
                    )
                    conn.commit()
            except Exception as e:
                print("Login log error:", e)

            return redirect(url_for("home"))

        else:
            flash("Invalid email or password!", "error")

    return render_template("login.html")

@app.route("/logout")
def logout():
    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO logs (ip, method, status_code, timestamp, username, event_type) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    request.remote_addr,
                    "LOGOUT",
                    200,
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    session.get("user_name", "Unknown"),
                    "logout"
                )
            )
            conn.commit()
    except Exception as e:
        print("Logout log error:", e)

    session.clear()
    return redirect(url_for("home"))

@app.route("/manage_roles", methods=["GET", "POST"])
def manage_roles():
    if not is_master_admin():
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    department_options = [
        "Finance", "Marketing", "Human Resource", 
        "Research", "Operations", "Data Management"
    ]

    with get_db_connection() as conn:
        if request.method == "POST":
            user_id = request.form["user_id"]
            new_role = int(request.form["new_role"])
            new_department = request.form.get("new_group_field")

            conn.execute(
                "UPDATE users SET user_role = ?, group_field = ? WHERE id = ?",
                (new_role, new_department, user_id)
            )
            conn.commit()
            flash("User role and department updated successfully.")

        users = conn.execute(
            """
            SELECT id, full_name, email, user_role, group_field 
            FROM users 
            WHERE id != ? AND is_verified = 1
            """,
            (session["user_id"],)
        ).fetchall()

    return render_template(
        "manage_roles.html",
        users=users,
        department_options=department_options
    )

@app.route("/verify_user/<int:user_id>", methods=["POST"])
def verify_user(user_id):
    if "user_id" not in session or session.get("user_type") not in [1, 2]:
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    group_field = session.get("group_field")

    with get_db_connection() as conn:
        user = conn.execute("SELECT group_field FROM users WHERE id = ?", (user_id,)).fetchone()

        if not user:
            flash("User not found.", "error")
            return redirect(url_for("manage_users"))

        if session["user_type"] == 2 and user["group_field"] != group_field:
            flash("You can only verify users from your department.", "error")
            return redirect(url_for("manage_users"))

        new_group = request.form.get("group_field") if session["user_type"] == 1 else user["group_field"]

        conn.execute("UPDATE users SET is_verified = 1, group_field = ? WHERE id = ?", (new_group, user_id))
        conn.commit()

    flash("User verified successfully.", "success")
    return redirect(url_for("manage_users"))

@app.route("/delete_user/<int:user_id>", methods=["POST"])
def delete_user(user_id):
    if "user_id" not in session or session.get("user_type") not in [1, 2]:
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    group_field = session.get("group_field")

    with get_db_connection() as conn:
        user = conn.execute("SELECT group_field FROM users WHERE id = ?", (user_id,)).fetchone()

        if not user:
            flash("User not found.", "error")
            return redirect(url_for("manage_users"))

        if session["user_type"] == 2 and user["group_field"] != group_field:
            flash("You can only delete users from your department.", "error")
            return redirect(url_for("manage_users"))

        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()

    flash("User deleted successfully.", "success")
    return redirect(url_for("manage_users"))

@app.route("/manage_users")
def manage_users():
    if "user_id" not in session or session.get("user_type") not in [1, 2]:
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    user_type = session["user_type"]
    group_field = session.get("group_field")
    current_user_id = session["user_id"]

    with get_db_connection() as conn:
        if user_type == 1:  
            users = conn.execute(
                """
                SELECT id, full_name, email, city, is_verified, user_role, group_field 
                FROM users 
                WHERE id != ? AND user_role != 1
                """, (current_user_id,)
            ).fetchall()
        else:  
            users = conn.execute(
                """
                SELECT id, full_name, email, city, is_verified, user_role, group_field 
                FROM users 
                WHERE user_role = 0 AND group_field = ?
                """, (group_field,)
            ).fetchall()

    return render_template("manage_users.html", users=users)

@app.route("/manage_homepage_images", methods=["GET", "POST"])
def manage_homepage_images():
    if not is_master_admin():
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":
        file = request.files.get("image")
        if file and file.filename != "":
            filename = secure_filename(file.filename)
            folder_path = os.path.join("static", "homepage_images")
            os.makedirs(folder_path, exist_ok=True)
            file_path = os.path.join(folder_path, filename)
            file.save(file_path)

            with get_db_connection() as conn:
                conn.execute(
                    "INSERT INTO homepage_images (filename, filepath, uploaded_at) VALUES (?, ?, ?)",
                    (filename, file_path, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
                )
                conn.commit()
            flash("✅ Image uploaded successfully.")
            return redirect(url_for("manage_homepage_images"))

    with get_db_connection() as conn:
        images = conn.execute("SELECT * FROM homepage_images").fetchall()

    return render_template("manage_homepage_images.html", images=images)


@app.route("/delete_homepage_image/<int:image_id>", methods=["POST"])
def delete_homepage_image(image_id):
    if not is_master_admin():
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    with get_db_connection() as conn:
        image = conn.execute("SELECT filepath FROM homepage_images WHERE id = ?", (image_id,)).fetchone()
        if image:
            try:
                os.remove(image["filepath"])  
            except Exception as e:
                print("File delete error:", e)

            conn.execute("DELETE FROM homepage_images WHERE id = ?", (image_id,))
            conn.commit()
            flash("🗑️ Image deleted successfully.")

    return redirect(url_for("manage_homepage_images"))


@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"]

        with get_db_connection() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if user:
            otp = str(random.randint(100000, 999999))
            session['otp'] = otp
            session['otp_user_id'] = user["id"]
            session['otp_expiry'] = (datetime.now() + timedelta(minutes=10)).isoformat()

            send_otp_email(email, otp)
            flash("OTP sent to your email.", "success")
            return redirect(url_for("verify_otp"))
        else:
            flash("Email not found.", "error")

    return render_template("forgot_password.html")


@app.route("/verify_otp", methods=["GET", "POST"])
def verify_otp():
    if request.method == "POST":
        input_otp = request.form["otp"]
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if datetime.fromisoformat(session.get('otp_expiry')) < datetime.now():
            flash("OTP expired. Try again.", "error")
            return redirect(url_for("forgot_password"))

        if input_otp != session.get("otp"):
            flash("Incorrect OTP.", "error")
            return redirect(url_for("verify_otp"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("verify_otp"))

        user_id = session.get("otp_user_id")
        with get_db_connection() as conn:
            conn.execute("UPDATE users SET password = ? WHERE id = ?", (password, user_id))
            conn.commit()

        session.pop("otp", None)
        session.pop("otp_user_id", None)
        session.pop("otp_expiry", None)

        flash("Password updated. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("verify_otp.html")

@app.route("/upload", methods=["GET", "POST"])
def upload_file():
    if "user_id" not in session or session.get("user_type") == 0:
        flash("You are not authorized to upload files.")
        return redirect(url_for("login"))

    user_type = session.get("user_type")
    group_field = session.get("group_field")
    departments = ["Finance", "Marketing", "Human Resource", "Research", "Operations", "Data Management"]

    if request.method == "POST":
        try:
            file = request.files.get("file")
            folder = request.form.get("folder")
            tags = request.form.get("tags")
            types = request.form.get("types")
            description = request.form.get("description")
            sensitivity = request.form.get("sensitivity")

            if user_type == 1:
                owner_group = request.form.get("department")  
                if not all([file, folder, tags, owner_group, description, sensitivity]):
                    flash("Please fill in all required fields.")
                    return redirect(url_for("upload_file"))
            elif user_type == 2:
                owner_group = group_field
                if not all([file, folder, tags, description, sensitivity]):
                    flash("Please fill in all required fields.")
                    return redirect(url_for("upload_file"))

            if not file or file.filename == "":
                flash("No file selected.")
                return redirect(url_for("upload_file"))

            filename = secure_filename(file.filename)
            folder_path = os.path.join("uploads", folder)
            os.makedirs(folder_path, exist_ok=True)
            upload_path = os.path.join(folder_path, filename)

            file.save(upload_path)

            upload_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

            with get_db_connection() as conn:
                conn.execute("""
                    INSERT INTO files (filename, department, filepath, owner_id, uploaded_at, description, sensitivity, tags, types)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    filename, owner_group, upload_path, session.get("user_id"),
                    upload_time, description, sensitivity, tags, types
                ))
                conn.commit()

            flash("✅ File uploaded successfully.")
            return redirect(url_for("upload_file"))

        except Exception as e:
            flash(f"Upload failed: {e}")
            print("Upload error:", e)
            return redirect(url_for("upload_file"))

    return render_template("upload.html",
                           user_type=user_type,
                           admin_id=session.get("user_id"),
                           departments=departments,
                           group_field=group_field)
        
@app.route("/view_uploaded_files", methods=["GET", "POST"])
def view_uploaded_files():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    user_type = session.get("user_type")
    group_field = session.get("group_field")

    with get_db_connection() as conn:
        if user_type == 1:  
            users = conn.execute("SELECT id, full_name FROM users WHERE user_type = 1  or  user_type = 2").fetchall()
            users_with_all = [{"id": -1, "full_name": "All Users"}] + [dict(row) for row in users]

            selected_user_id = None
            if request.method == "POST":
                selected_user_id = int(request.form.get("selected_user"))
            elif 'selected_user' in request.args:
                selected_user_id = int(request.args.get("selected_user"))

            selected_id = selected_user_id if selected_user_id is not None else -1

            if selected_id != -1:
                files = conn.execute("""
                    SELECT files.*, u1.full_name as uploader_name
                    FROM files
                    JOIN users u1 ON files.owner_id = u1.id
                    WHERE files.owner_id = ?
                """, (selected_id,)).fetchall()
            else:
                files = conn.execute("""
                    SELECT files.*, u1.full_name as uploader_name
                    FROM files
                    JOIN users u1 ON files.owner_id = u1.id
                """).fetchall()

            files = [dict(file) | {'can_delete': True} for file in files]

            return render_template("view_uploaded_files.html",
                                   users=users_with_all,
                                   files=files,
                                   selected_id=selected_id,
                                   is_admin=True)

        elif user_type == 2:  
            files = conn.execute("""
                SELECT files.*, u1.full_name as uploader_name, u1.group_field as uploader_group
                FROM files
                JOIN users u1 ON files.owner_id = u1.id
            """).fetchall()

            updated_files = []
            for file in files:
                file = dict(file)
                if file.get("sensitivity", "non-sensitive") == "non-sensitive" or file.get("uploader_group") == group_field:
                    file["can_view"] = True
                else:
                    file["can_view"] = False

                file["can_delete"] = (file["owner_id"] == user_id)

                if file["can_view"]:
                    updated_files.append(file)

            return render_template("view_uploaded_files.html",
                                   files=updated_files,
                                   is_admin=True,
                                   selected_id=-1)   

        else:  
            files = conn.execute("""
                SELECT files.*, u1.full_name as uploader_name, u1.group_field as uploader_group
                FROM files
                JOIN users u1 ON files.owner_id = u1.id
            """).fetchall()

            visible_files = []
            for file in files:
                file = dict(file)
                if file.get('sensitivity', 'non-sensitive') == 'non-sensitive' or file.get('uploader_group') == group_field:
                    visible_files.append(file)

            return render_template("view_uploaded_files.html",
                                   files=visible_files,
                                   is_admin=False,
                                   selected_id=-1)  


@app.route("/view_file/<int:file_id>")
def view_file(file_id):
    with get_db_connection() as conn:
        file = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
        if not file:
            return "File not found", 404

        filepath = file["filepath"]
        if os.path.exists(filepath):
            return send_file(filepath, as_attachment=False)
        else:
            return "File not found", 404

@app.route("/download/<int:file_id>")
def download_file(file_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    with get_db_connection() as conn:
        file = conn.execute("SELECT filename, filepath FROM files WHERE id = ?", (file_id,)).fetchone()

    if not file:
        return "File not found!", 404

    return send_from_directory(directory=os.path.dirname(file["filepath"]), path=file["filename"], as_attachment=True)

@app.route("/delete_file/<int:file_id>", methods=["POST"])
def delete_file(file_id):
    if "user_id" not in session:
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    print("Inside the delete routine")
    user_id = session["user_id"]
    user_role = session.get("user_type")
    group_field = session.get("group_field")
    selected_user_id = int(request.form.get("selected_user_id", -1))  

    with get_db_connection() as conn:
        file = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()

        if not file:
            flash("File not found.", "error")
            return redirect(url_for("view_uploaded_files", selected_user=selected_user_id))

        uploader_id = file["owner_id"]

        if user_role == 1:
            conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
            conn.commit()
            flash("✅ File deleted successfully.", "success")

        elif user_role == 2:
            uploader = conn.execute(
                "SELECT user_role, group_field FROM users WHERE id = ?", (uploader_id,)
            ).fetchone()

            if uploader:
                if uploader_id == user_id or (uploader["user_role"] == 2 and uploader["group_field"] == group_field):
                    conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
                    conn.commit()
                    flash("✅ File deleted successfully.", "success")
                else:
                    flash("❌ You can only delete files uploaded by yourself or your department people.", "error")
            else:
                flash("❌ Uploader not found.", "error")
        else:
            flash("❌ You are not authorized to delete files.", "error")

    return redirect(url_for("view_uploaded_files", selected_user=selected_user_id))

@app.after_request
def log_request(response):
    try:
        ip = request.remote_addr
        method = request.method
        status = response.status_code
        path = request.path
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        username = session.get("user_name", "Anonymous")
        event_type = "request"

        page_titles = {
            "/": "Home Page",
            "/login": "User Login Page",
            "/admin_login": "Admin Login Page",
            "/group_admin": "Group Admin Login Page",
            "/admin_dashboard": "Master Admin Dashboard",
            "/group_admin_dashboard": "Group Admin Dashboard",
            "/dashboard": "Generic User Dashboard",
            "/upload_file": "Upload File Page",
            "/view_uploaded_files": "View Uploaded Files",
            "/manage_users": "Manage Users",
            "/view_logs": "System Logs Page",
            "/logout": "Logout Page",
        }

        page = page_titles.get(path, path)  

        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO logs (ip, method, status_code, timestamp, username, event_type, page) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (ip, method, status, timestamp, username, event_type, page)
            )
            conn.commit()
    except Exception as e:
        print("Log error:", e)

    return response


@app.route("/view_logs", methods=["GET", "POST"])
def view_logs():
    if session.get("user_type") != 1:
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    search_username = request.form.get("search_username") if request.method == "POST" else ""

    query = "SELECT * FROM logs WHERE (event_type = 'login' OR event_type = 'logout')"
    params = []

    if search_username:
        query += " AND username LIKE ?"
        params.append(f"%{search_username}%")

    query += " ORDER BY timestamp DESC"

    with get_db_connection() as conn:
        logs = conn.execute(query, params).fetchall()

    return render_template("view_logs.html", logs=logs, search_username=search_username)

if __name__ == "__main__":
    app.run(debug=True)

