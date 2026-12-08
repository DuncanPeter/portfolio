import sqlite3
import os
from datetime import datetime, timedelta
from flask_wtf.csrf import CSRFProtect
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from database import initialize_database, get_connection, DATABASE
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

app = Flask(__name__)
import os

app.secret_key = os.environ.get("SECRET_KEY")
csrf = CSRFProtect(app)
from datetime import datetime, timedelta

# SESSION SECURITY
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_REFRESH_EACH_REQUEST"] = True

# ==========================================
# AUTOMATIC SESSION TIMEOUT
# ==========================================

@app.before_request
def check_session_timeout():

    if "user_id" not in session:
        return

    from datetime import datetime

    now = datetime.now().timestamp()
    last_activity = session.get("last_activity")

    if last_activity is not None:

        inactive_time = now - last_activity

        if inactive_time > 1800:

            session.clear()

            flash(
                "Your session expired due to 30 minutes of inactivity. Please log in again.",
                "error"
            )

            return redirect(url_for("login"))

    session["last_activity"] = now

# ==========================================
# DATABASE BACKUP CONFIGURATION
# ==========================================

BACKUP_FOLDER = os.path.join(app.root_path, "backups")

os.makedirs(BACKUP_FOLDER, exist_ok=True)
app.secret_key = "change-this-to-a-long-random-secret"
# ==========================================
# DATABASE BACKUP FUNCTION
# ==========================================

def create_database_backup():

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    backup_filename = f"business_backup_{timestamp}.db"

    backup_path = os.path.join(BACKUP_FOLDER, backup_filename)

    source = get_connection()

    destination = sqlite3.connect(backup_path)

    try:
        source.backup(destination)

    finally:
        destination.close()
        source.close()

    return backup_path

# ==========================================
# DATABASE RESTORATION FUNCTION
# ==========================================

def restore_database_backup(backup_path):

    # Verify that the backup file exists
    if not os.path.isfile(backup_path):
        raise FileNotFoundError("Backup file does not exist.")

    # Verify that the backup is a valid SQLite database
    check_connection = sqlite3.connect(
        f"file:{os.path.abspath(backup_path)}?mode=ro",
        uri=True
    )

    try:
        result = check_connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()

        if not result or result[0] != "ok":
            raise ValueError("Backup database is damaged.")

    finally:
        check_connection.close()

    # Create a safety backup of the current database
    create_database_backup()

    # Restore the selected backup
    source = sqlite3.connect(
        f"file:{os.path.abspath(backup_path)}?mode=ro",
        uri=True
    )

    destination = sqlite3.connect(DATABASE)

    try:
        source.backup(destination)

    finally:
        destination.close()
        source.close()

# ==========================================
# LIST DATABASE BACKUPS
# ==========================================

def get_database_backups():

    backups = []

    for filename in os.listdir(BACKUP_FOLDER):

        if filename.endswith(".db"):

            file_path = os.path.join(BACKUP_FOLDER, filename)

            file_size = os.path.getsize(file_path)

            created = datetime.fromtimestamp(
                os.path.getmtime(file_path)
            )

            backups.append({
                "filename": filename,
                "created": created.strftime("%d-%m-%Y %H:%M:%S"),
                "size": round(file_size / 1024, 2)
            })

    backups.sort(
        key=lambda backup: backup["filename"],
        reverse=True
    )

    return backups



# ==========================================
# ACTIVITY LOGGING
# ==========================================

def log_activity(action, description, username=None):

    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO activity_logs (
                user_id, username, action, description
            )
            VALUES (?, ?, ?, ?)
        """, (
            session.get("user_id"),
            username or session.get("username", "System"),
            action,
            description
        ))

        connection.commit()

    except Exception as error:
        connection.rollback()
        print("Activity logging error:", error)

    finally:
        connection.close()


# ==========================================
# ACCESS CONTROL
# ==========================================

def login_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in to access this page.", "error")
            return redirect(url_for("login"))

        connection = get_connection()

        try:
            user = connection.execute("""
                SELECT is_active
                FROM users
                WHERE id = ?
            """, (session["user_id"],)).fetchone()

        finally:
            connection.close()

        if user is None or not user["is_active"]:
            session.clear()
            flash(
                "Your account is inactive. Please contact the owner.",
                "error"
            )
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return decorated_function


def owner_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))

        if session.get("role") != "owner":
            flash("You do not have permission to access this page.", "error")
            return redirect(url_for("dashboard"))

        return function(*args, **kwargs)

    return decorated_function


# ==========================================
# OWNER REGISTRATION
# ==========================================

@app.route("/register-owner", methods=["GET", "POST"])
def register_owner():

    connection = get_connection()

    try:
        existing_owner = connection.execute("""
            SELECT id FROM users WHERE role = 'owner'
        """).fetchone()

        if existing_owner:
            flash("An owner account already exists.", "error")
            return redirect(url_for("login"))

        if request.method == "POST":

            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or len(password) < 8:
                flash(
                    "Enter a username and a password of at least 8 characters.",
                    "error"
                )

            else:
                password_hash = generate_password_hash(password)

                connection.execute("""
                    INSERT INTO users (username, password_hash, role)
                    VALUES (?, ?, 'owner')
                """, (username, password_hash))

                connection.commit()

                log_activity(
                    "OWNER REGISTRATION",
                    f"Created owner account: {username}",
                    username=username
                )

                flash(
                    "Owner account created successfully. Please log in.",
                    "success"
                )

                return redirect(url_for("login"))

    except Exception:
        connection.rollback()
        flash("Registration failed. The username may already exist.", "error")

    finally:
        connection.close()

    return render_template("register_owner.html")

# ==========================================
# BUSINESS PROFILE SETTINGS
# ==========================================

@app.route("/business-settings", methods=["GET", "POST"])
@owner_required
def business_settings():

    connection = get_connection()

    try:

        if request.method == "POST":

            business_name = request.form.get(
                "business_name", ""
            ).strip()

            phone = request.form.get("phone", "").strip()
            email = request.form.get("email", "").strip()
            address = request.form.get("address", "").strip()
            currency = request.form.get("currency", "KSh").strip()

            if not business_name or not currency:

                flash(
                    "Business name and currency are required.",
                    "error"
                )

            else:

                connection.execute("""
                    UPDATE business_settings
                    SET
                        business_name = ?,
                        phone = ?,
                        email = ?,
                        address = ?,
                        currency = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = 1
                """, (
                    business_name,
                    phone,
                    email,
                    address,
                    currency
                ))

                connection.commit()

                log_activity(
                    "BUSINESS SETTINGS UPDATED",
                    "Business profile information was updated."
                )

                flash(
                    "Business settings updated successfully!",
                    "success"
                )

                return redirect(url_for("business_settings"))

        settings = connection.execute("""
            SELECT *
            FROM business_settings
            WHERE id = 1
        """).fetchone()

        return render_template(
            "business_settings.html",
            settings=settings
        )

    finally:
        connection.close()


@app.route("/database-backup", methods=["GET", "POST"])
@owner_required
def database_backup():

    if request.method == "POST":

        try:
            backup_path = create_database_backup()

            flash("Database backup created successfully!", "success")

            return send_file(
                backup_path,
                as_attachment=True,
                download_name=os.path.basename(backup_path)
            )

        except Exception as e:

            flash(f"Backup failed: {str(e)}", "error")

            return redirect(url_for("database_backup"))

    return render_template(
        "database_backup.html",
        backups=get_database_backups()
    )

# ==========================================
# RESTORE DATABASE BACKUP
# ==========================================

@app.route("/database-restore/<filename>", methods=["POST"])
@owner_required
def database_restore(filename):

    try:

        # Accept only backup filenames
        if (
            filename != os.path.basename(filename)
            or not filename.startswith("business_backup_")
            or not filename.endswith(".db")
        ):
            flash("Invalid backup file selected.", "error")
            return redirect(url_for("database_backup"))

        backup_path = os.path.join(BACKUP_FOLDER, filename)

        if not os.path.isfile(backup_path):
            flash("Selected backup file was not found.", "error")
            return redirect(url_for("database_backup"))

        restore_database_backup(backup_path)

        # Require a fresh login after restoration
        session.clear()

        flash(
            "Database restored successfully. Please log in again.",
            "success"
        )

        return redirect(url_for("login"))

    except Exception as e:

        flash(f"Database restoration failed: {str(e)}", "error")

        return redirect(url_for("database_backup"))

# ==========================================
# LOGIN
# ==========================================



@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        connection = get_connection()

        try:
            user = connection.execute("""
                SELECT * FROM users WHERE username = ?
            """, (username,)).fetchone()

            if not user:
                connection.execute("""
                    INSERT INTO activity_logs (
                        user_id, username, action, description
                    )
                    VALUES (NULL, ?, ?, ?)
                """, (
                    username or "Unknown",
                    "FAILED LOGIN",
                    "Login attempted with an unknown username."
                ))

                connection.commit()

                flash("Invalid username or password.", "error")
                return redirect(url_for("login"))

            if not user["is_active"]:
                flash(
                    "Your account has been deactivated. Contact the owner.",
                    "error"
                )
                return redirect(url_for("login"))

            now = datetime.now()

            # Check whether the account is locked
            if user["locked_until"]:

                locked_time = datetime.strptime(
                    user["locked_until"],
                    "%Y-%m-%d %H:%M:%S"
                )

                if now < locked_time:
                    remaining = int(
                        (locked_time - now).total_seconds() + 59
                    ) // 60

                    flash(
                        f"Account temporarily locked. Try again in "
                        f"{remaining} minute(s).",
                        "error"
                    )
                    return redirect(url_for("login"))

                else:
                    connection.execute("""
                        UPDATE users
                        SET failed_login_attempts = 0,
                            locked_until = NULL
                        WHERE id = ?
                    """, (user["id"],))

            # Check password
            if check_password_hash(
                user["password_hash"], password
            ):

                connection.execute("""
                    UPDATE users
                    SET failed_login_attempts = 0,
                        locked_until = NULL
                    WHERE id = ?
                """, (user["id"],))

                connection.execute("""
                    INSERT INTO activity_logs (
                        user_id, username, action, description
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    user["id"],
                    user["username"],
                    "LOGIN",
                    f"{user['username']} logged into the system."
                ))

                connection.commit()

                # Start a permanent 30-minute session
                session.clear()
                session.permanent = True

                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]

                flash("Login successful!", "success")
                return redirect(url_for("dashboard"))

            # Incorrect password: increase failed attempts
            attempts = user["failed_login_attempts"] + 1

            if attempts >= 5:

                lock_time = now + timedelta(minutes=15)

                connection.execute("""
                    UPDATE users
                    SET failed_login_attempts = 5,
                        locked_until = ?
                    WHERE id = ?
                """, (
                    lock_time.strftime("%Y-%m-%d %H:%M:%S"),
                    user["id"]
                ))

                description = (
                    "Account locked after 5 consecutive failed login attempts."
                )

                flash(
                    "Too many incorrect attempts. "
                    "Your account is locked for 15 minutes.",
                    "error"
                )

            else:

                connection.execute("""
                    UPDATE users
                    SET failed_login_attempts = ?
                    WHERE id = ?
                """, (attempts, user["id"]))

                description = (
                    f"Incorrect password. Failed attempt {attempts} of 5."
                )

                flash("Invalid username or password.", "error")

            connection.execute("""
                INSERT INTO activity_logs (
                    user_id, username, action, description
                )
                VALUES (?, ?, ?, ?)
            """, (
                user["id"],
                user["username"],
                "FAILED LOGIN",
                description
            ))

            connection.commit()

        finally:
            connection.close()

        return redirect(url_for("login"))

    return render_template("login.html")



# ==========================================
# LOGOUT
# ==========================================

@app.route("/logout")
def logout():

    if "user_id" in session:
        log_activity(
            "LOGOUT",
            f"{session.get('username')} logged out."
        )

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# ==========================================
# DASHBOARD
# ==========================================


@app.route("/")
@login_required
def dashboard():

    connection = get_connection()

    try:
        total_products = connection.execute("""
            SELECT COUNT(*) AS total FROM products
        """).fetchone()["total"]

        total_stock = connection.execute("""
            SELECT COALESCE(SUM(quantity), 0) AS total
            FROM products
        """).fetchone()["total"]

        stock_investment = connection.execute("""
            SELECT COALESCE(SUM(quantity * buying_price), 0) AS total
            FROM products
        """).fetchone()["total"]

        daily = connection.execute("""
            SELECT
                COALESCE(SUM(total_amount), 0) AS revenue,
                COALESCE(SUM(gross_profit), 0) AS profit
            FROM sales
            WHERE date(sale_date) = date('now', 'localtime')
        """).fetchone()

        monthly = connection.execute("""
            SELECT
                COALESCE(SUM(total_amount), 0) AS revenue,
                COALESCE(SUM(gross_profit), 0) AS profit
            FROM sales
            WHERE strftime('%Y-%m', sale_date, 'localtime')
                  = strftime('%Y-%m', 'now', 'localtime')
        """).fetchone()

        low_stock = connection.execute("""
            SELECT *
            FROM products
            WHERE quantity <= low_stock_limit
            ORDER BY quantity ASC
        """).fetchall()

        out_of_stock = connection.execute("""
            SELECT *
            FROM products
            WHERE quantity = 0
            ORDER BY product_name ASC
        """).fetchall()

        sales_trend = connection.execute("""
            SELECT
                date(sale_date, 'localtime') AS sale_day,
                COALESCE(SUM(total_amount), 0) AS revenue,
                COALESCE(SUM(gross_profit), 0) AS profit
            FROM sales
            WHERE date(sale_date, 'localtime')
                  >= date('now', 'localtime', '-6 days')
              AND date(sale_date, 'localtime')
                  <= date('now', 'localtime')
            GROUP BY date(sale_date, 'localtime')
            ORDER BY sale_day ASC
        """).fetchall()

        top_products = connection.execute("""
            SELECT
                products.product_name,
                SUM(sale_items.quantity)
                - COALESCE(SUM(returned.quantity), 0) AS net_quantity
            FROM products
            JOIN sale_items
                ON products.id = sale_items.product_id
            LEFT JOIN (
                SELECT
                    sale_item_id,
                    SUM(quantity) AS quantity
                FROM sales_return_items
                GROUP BY sale_item_id
            ) AS returned
                ON sale_items.id = returned.sale_item_id
            GROUP BY products.id
            ORDER BY net_quantity DESC
            LIMIT 5
        """).fetchall()

        monthly_trend = connection.execute("""
            SELECT
                strftime('%Y-%m', sale_date, 'localtime') AS sale_month,
                COALESCE(SUM(total_amount), 0) AS revenue,
                COALESCE(SUM(total_cost), 0) AS cost,
                COALESCE(SUM(gross_profit), 0) AS profit
            FROM sales
            WHERE date(sale_date, 'localtime')
                  >= date('now', 'localtime', 'start of month', '-5 months')
              AND date(sale_date, 'localtime')
                  <= date('now', 'localtime')
            GROUP BY strftime('%Y-%m', sale_date, 'localtime')
            ORDER BY sale_month ASC
        """).fetchall()

        total_period_revenue = sum(
            month["revenue"] for month in monthly_trend
        )

        total_period_profit = sum(
            month["profit"] for month in monthly_trend
        )

        best_month = (
            max(monthly_trend, key=lambda month: month["revenue"])
            if monthly_trend else None
        )

        best_product = top_products[0] if top_products else None

    finally:
        connection.close()

   
    return render_template(
        "dashboard.html",
        total_products=total_products,
        total_stock=total_stock,
        stock_investment=stock_investment,
        daily=daily,
        monthly=monthly,
        low_stock=low_stock,
        out_of_stock=out_of_stock,
        sales_trend=sales_trend,
        top_products=top_products,
        monthly_trend=monthly_trend,
        total_period_revenue=total_period_revenue,
        total_period_profit=total_period_profit,
        best_month=best_month,
        best_product=best_product
    )


    


# ==========================================
# PRODUCT MANAGEMENT
# ==========================================

@app.route("/products", methods=["GET", "POST"])
@login_required
def products():

    if request.method == "POST":

        connection = get_connection()

        try:
            name = request.form["product_name"].strip()
            sku = request.form.get("sku", "").strip() or None
            category = request.form.get("category", "").strip()

            buying_price = float(request.form["buying_price"])
            selling_price = float(request.form["selling_price"])
            quantity = int(request.form["quantity"])
            low_stock_limit = int(request.form["low_stock_limit"])

            if not name:
                raise ValueError("Product name is required.")

            if buying_price < 0 or selling_price < 0:
                raise ValueError("Prices cannot be negative.")

            if quantity < 0 or low_stock_limit < 0:
                raise ValueError("Quantities cannot be negative.")

            cursor = connection.execute("""
                INSERT INTO products (
                    product_name, sku, category,
                    buying_price, selling_price,
                    quantity, low_stock_limit
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                name, sku, category,
                buying_price, selling_price,
                quantity, low_stock_limit
            ))

            product_id = cursor.lastrowid
            if quantity > 0:

             connection.execute("""
             INSERT INTO inventory_batches (
             product_id,
             purchase_id,
             initial_quantity,
             remaining_quantity,
             expiry_date
        )
             VALUES (?, NULL, ?, ?, NULL)
          """, (
             product_id,
             quantity,
             quantity
    ))
            if quantity > 0:

                connection.execute("""
                    INSERT INTO purchases (
                        product_id, quantity, unit_cost, total_cost
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    product_id, quantity,
                    buying_price, buying_price * quantity
                ))

                connection.execute("""
                    INSERT INTO stock_movements (
                        product_id, movement_type, quantity, notes
                    )
                    VALUES (?, 'purchase', ?, ?)
                """, (
                    product_id, quantity, "Opening stock"
                ))

            connection.commit()

            log_activity(
                "PRODUCT REGISTRATION",
                f"Registered product: {name}. Opening quantity: {quantity}."
            )

            flash("Product added successfully!", "success")

        except ValueError as error:
            connection.rollback()
            flash(str(error), "error")

        except Exception:
            connection.rollback()
            flash(
                "Unable to add product. Check the product code and try again.",
                "error"
            )

        finally:
            connection.close()

        return redirect(url_for("products"))

    connection = get_connection()

    try:
        all_products = connection.execute("""
            SELECT * FROM products
            ORDER BY product_name ASC
        """).fetchall()

    finally:
        connection.close()

    return render_template("products.html", products=all_products)


# ==========================================
# STOCK PURCHASES / RESTOCKING
# ==========================================



@app.route("/purchases", methods=["GET", "POST"])
@login_required
def purchases():

    connection = get_connection()

    try:

        if request.method == "POST":

            product_id = request.form.get("product_id")
            quantity = request.form.get("quantity")
            unit_cost = request.form.get("unit_cost")
            supplier_id = request.form.get("supplier_id") or None
            expiry_date = request.form.get("expiry_date") or None

            try:
                product_id = int(product_id)
                quantity = int(quantity)
                unit_cost = float(unit_cost)

                if quantity <= 0 or unit_cost <= 0:
                    raise ValueError()

            except (ValueError, TypeError):
                flash("Enter valid purchase details.", "error")
                return redirect(url_for("purchases"))

            product = connection.execute("""
                SELECT * FROM products WHERE id = ?
            """, (product_id,)).fetchone()

            if product is None:
                flash("Selected product was not found.", "error")
                return redirect(url_for("purchases"))

            if supplier_id:
                supplier = connection.execute("""
                    SELECT id FROM suppliers WHERE id = ?
                """, (supplier_id,)).fetchone()

                if supplier is None:
                    flash("Selected supplier was not found.", "error")
                    return redirect(url_for("purchases"))

            total_cost = round(quantity * unit_cost, 2)

            old_quantity = product["quantity"]
            old_cost = product["buying_price"]

            new_quantity = old_quantity + quantity

            new_average_cost = (
                (old_quantity * old_cost) + total_cost
            ) / new_quantity

            # Record the purchase
            purchase_cursor = connection.execute("""
                INSERT INTO purchases (
                    product_id,
                    supplier_id,
                    quantity,
                    unit_cost,
                    total_cost,
                    expiry_date
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                product_id,
                supplier_id,
                quantity,
                unit_cost,
                total_cost,
                expiry_date
            ))

            purchase_id = purchase_cursor.lastrowid

            # Create a separate inventory batch
            connection.execute("""
                INSERT INTO inventory_batches (
                    product_id,
                    purchase_id,
                    initial_quantity,
                    remaining_quantity,
                    expiry_date
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                product_id,
                purchase_id,
                quantity,
                quantity,
                expiry_date
            ))

            # Update product stock and weighted-average cost
            connection.execute("""
                UPDATE products
                SET quantity = ?,
                    buying_price = ?
                WHERE id = ?
            """, (
                new_quantity,
                new_average_cost,
                product_id
            ))

            # Record stock movement
            connection.execute("""
                INSERT INTO stock_movements (
                    product_id,
                    movement_type,
                    quantity,
                    notes
                )
                VALUES (?, 'purchase', ?, ?)
            """, (
                product_id,
                quantity,
                "Stock purchase/restocking"
            ))

            connection.commit()

            log_activity(
                "STOCK PURCHASE",
                f"Restocked {product['product_name']}: "
                f"{quantity} units at KSh {unit_cost:.2f}. "
                f"Total: KSh {total_cost:.2f}. "
                f"Expiry date: {expiry_date or 'Not specified'}."
            )

            flash(
                "Stock purchase recorded successfully!",
                "success"
            )

            return redirect(url_for("purchases"))

        products_list = connection.execute("""
            SELECT id, product_name, quantity, buying_price
            FROM products
            ORDER BY product_name
        """).fetchall()

        suppliers_list = connection.execute("""
            SELECT id, supplier_name
            FROM suppliers
            ORDER BY supplier_name
        """).fetchall()

        purchase_history = connection.execute("""
            SELECT
                purchases.*,
                products.product_name,
                suppliers.supplier_name AS display_supplier
            FROM purchases
            JOIN products
                ON purchases.product_id = products.id
            LEFT JOIN suppliers
                ON purchases.supplier_id = suppliers.id
            ORDER BY purchases.id DESC
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "purchases.html",
        products=products_list,
        suppliers=suppliers_list,
        purchase_history=purchase_history
    )



# ==========================================
# SALES MANAGEMENT
# ==========================================




@app.route("/sales", methods=["GET", "POST"])
@login_required
def sales():

    if request.method == "POST":

        connection = get_connection()

        try:
            customer_value = request.form.get("customer_id", "").strip()
            customer_id = int(customer_value) if customer_value else None

            product_ids = request.form.getlist("product_id")
            quantities = request.form.getlist("quantity")

            if not product_ids or len(product_ids) != len(quantities):
                raise ValueError("Please select at least one product.")

            requested_items = {}

            for product_id, quantity in zip(product_ids, quantities):

                if not product_id:
                    raise ValueError("Please select a product for every row.")

                product_id = int(product_id)
                quantity = int(quantity)

                if quantity <= 0:
                    raise ValueError("Quantity must be greater than zero.")

                requested_items[product_id] = (
                    requested_items.get(product_id, 0) + quantity
                )

            connection.execute("BEGIN IMMEDIATE")

            customer = None

            if customer_id is not None:
                customer = connection.execute("""
                    SELECT * FROM customers WHERE id = ?
                """, (customer_id,)).fetchone()

                if customer is None:
                    raise ValueError("Selected customer does not exist.")

            sale_items = []
            revenue = 0
            cost = 0

            for product_id, quantity in requested_items.items():

                product = connection.execute("""
                    SELECT * FROM products WHERE id = ?
                """, (product_id,)).fetchone()

                if product is None:
                    raise ValueError("A selected product does not exist.")

                batches = connection.execute("""
                    SELECT *
                    FROM inventory_batches
                    WHERE product_id = ?
                    AND remaining_quantity > 0
                    ORDER BY
                        CASE
                            WHEN expiry_date IS NULL THEN 1
                            ELSE 0
                        END,
                        expiry_date ASC,
                        id ASC
                """, (product_id,)).fetchall()

                batch_stock = sum(
                    batch["remaining_quantity"] for batch in batches
                )

                if quantity > product["quantity"]:
                    raise ValueError(
                        f"Insufficient stock for {product['product_name']}. "
                        f"Only {product['quantity']} available."
                    )

                if quantity > batch_stock:
                    raise ValueError(
                        f"Batch stock mismatch for {product['product_name']}. "
                        "Please contact the owner before completing this sale."
                    )

                selling_price = float(product["selling_price"])
                buying_price = float(product["buying_price"])

                subtotal = round(selling_price * quantity, 2)
                item_cost = round(buying_price * quantity, 2)

                revenue += subtotal
                cost += item_cost

                sale_items.append({
                    "product_id": product_id,
                    "product_name": product["product_name"],
                    "quantity": quantity,
                    "selling_price": selling_price,
                    "buying_price": buying_price,
                    "subtotal": subtotal,
                    "batches": batches
                })

            revenue = round(revenue, 2)
            cost = round(cost, 2)
            profit = round(revenue - cost, 2)

            cursor = connection.execute("""
                INSERT INTO sales (
                    customer_id,
                    total_amount,
                    total_cost,
                    gross_profit
                )
                VALUES (?, ?, ?, ?)
            """, (customer_id, revenue, cost, profit))

            sale_id = cursor.lastrowid

            for item in sale_items:

                sale_item_cursor = connection.execute("""
                    INSERT INTO sale_items (
                        sale_id,
                        product_id,
                        quantity,
                        selling_price,
                        unit_cost,
                        subtotal
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    sale_id,
                    item["product_id"],
                    item["quantity"],
                    item["selling_price"],
                    item["buying_price"],
                    item["subtotal"]
                ))

                sale_item_id = sale_item_cursor.lastrowid

                # Allocate stock using FEFO
                quantity_to_deduct = item["quantity"]

                for batch in item["batches"]:

                    if quantity_to_deduct <= 0:
                        break

                    available = batch["remaining_quantity"]

                    allocated_quantity = min(
                        available,
                        quantity_to_deduct
                    )

                    connection.execute("""
                        UPDATE inventory_batches
                        SET remaining_quantity = remaining_quantity - ?
                        WHERE id = ?
                    """, (
                        allocated_quantity,
                        batch["id"]
                    ))

                    connection.execute("""
                        INSERT INTO sale_item_batch_allocations (
                            sale_item_id,
                            batch_id,
                            quantity
                        )
                        VALUES (?, ?, ?)
                    """, (
                        sale_item_id,
                        batch["id"],
                        allocated_quantity
                    ))

                    quantity_to_deduct -= allocated_quantity

                if quantity_to_deduct > 0:
                    raise ValueError(
                        f"Unable to allocate all stock for "
                        f"{item['product_name']}."
                    )

                connection.execute("""
                    UPDATE products
                    SET quantity = quantity - ?
                    WHERE id = ?
                """, (
                    item["quantity"],
                    item["product_id"]
                ))

                connection.execute("""
                    INSERT INTO stock_movements (
                        product_id,
                        movement_type,
                        quantity,
                        notes
                    )
                    VALUES (?, 'sale', ?, ?)
                """, (
                    item["product_id"],
                    -item["quantity"],
                    f"Sale transaction #{sale_id}"
                ))

            connection.commit()

            customer_name = (
                customer["customer_name"]
                if customer else "Walk-in customer"
            )

            log_activity(
                "SALE",
                f"Sale #{sale_id}: {len(sale_items)} product types. "
                f"Customer: {customer_name}. "
                f"Revenue: KSh {revenue:.2f}. "
                f"Gross profit: KSh {profit:.2f}."
            )

            flash(
                f"Sale #{sale_id} recorded successfully! "
                f"Revenue: KSh {revenue:.2f} | "
                f"Gross profit: KSh {profit:.2f}",
                "success"
            )

        except (ValueError, TypeError) as error:
            connection.rollback()
            flash(str(error), "error")

       
        except Exception as error:
            connection.rollback()
            app.logger.exception("Sale processing failed")
            flash(
                f"Sale failed: {error}",
                "error"
            )

        finally:
            connection.close()

        return redirect(url_for("sales"))

    connection = get_connection()

    try:
        available_products = connection.execute("""
            SELECT * FROM products
            ORDER BY product_name
        """).fetchall()

        customer_list = connection.execute("""
            SELECT * FROM customers
            ORDER BY customer_name
        """).fetchall()

        sales_history = connection.execute("""
            SELECT
                sales.id,
                sales.sale_date,
                COALESCE(customers.customer_name, 'Walk-in') AS customer_name,
                GROUP_CONCAT(
                    products.product_name || ' (x' ||
                    sale_items.quantity || ')',
                    ', '
                ) AS products_sold,
                SUM(sale_items.quantity) AS total_quantity,
                sales.total_amount,
                sales.total_cost,
                sales.gross_profit
            FROM sales
            JOIN sale_items ON sales.id = sale_items.sale_id
            JOIN products ON sale_items.product_id = products.id
            LEFT JOIN customers ON sales.customer_id = customers.id
            GROUP BY sales.id
            ORDER BY sales.id DESC
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "sales.html",
        products=available_products,
        customers=customer_list,
        sales=sales_history
    )


@app.route("/sales-returns", methods=["GET", "POST"])
@owner_required
def sales_returns():

    connection = get_connection()

    if request.method == "POST":

        try:
            sale_id = int(request.form.get("sale_id", ""))
            sale_item_id = int(request.form.get("sale_item_id", ""))
            quantity = int(request.form.get("quantity", ""))
            return_reason = request.form.get(
                "return_reason", ""
            ).strip()

            if quantity <= 0:
                raise ValueError(
                    "Return quantity must be greater than zero."
                )

            if not return_reason:
                raise ValueError(
                    "Please provide a reason for the return."
                )

            connection.execute("BEGIN IMMEDIATE")

            # Confirm the original sale exists
            sale = connection.execute("""
                SELECT *
                FROM sales
                WHERE id = ?
            """, (sale_id,)).fetchone()

            if sale is None:
                raise ValueError(
                    "The selected sale does not exist."
                )

            # Get the original sale item
            sale_item = connection.execute("""
                SELECT
                    sale_items.*,
                    products.product_name
                FROM sale_items
                JOIN products
                    ON sale_items.product_id = products.id
                WHERE sale_items.id = ?
                  AND sale_items.sale_id = ?
            """, (sale_item_id, sale_id)).fetchone()

            if sale_item is None:
                raise ValueError(
                    "The selected product does not belong to this sale."
                )

            # Calculate quantities already returned
            previous_returns = connection.execute("""
                SELECT COALESCE(SUM(quantity), 0) AS returned_quantity
                FROM sales_return_items
                WHERE sale_item_id = ?
            """, (sale_item_id,)).fetchone()

            returned_quantity = previous_returns["returned_quantity"]

            remaining_quantity = (
                sale_item["quantity"] - returned_quantity
            )

            if remaining_quantity <= 0:
                raise ValueError(
                    "This product has already been fully returned."
                )

            if quantity > remaining_quantity:
                raise ValueError(
                    f"Only {remaining_quantity} unit(s) "
                    "can still be returned."
                )

            # Calculate refund using original selling price
            refund_price = float(sale_item["selling_price"])

            refund_amount = round(
                refund_price * quantity, 2
            )

            # Create the return record
            cursor = connection.execute("""
                INSERT INTO sales_returns (
                    sale_id,
                    customer_id,
                    refund_amount,
                    return_reason,
                    processed_by
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                sale_id,
                sale["customer_id"],
                refund_amount,
                return_reason,
                session.get("username", "Unknown")
            ))

            return_id = cursor.lastrowid

            # Save returned product details
            return_item_cursor = connection.execute("""
                INSERT INTO sales_return_items (
                    return_id,
                    sale_item_id,
                    product_id,
                    quantity,
                    refund_price,
                    refund_total
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                return_id,
                sale_item_id,
                sale_item["product_id"],
                quantity,
                refund_price,
                refund_amount
            ))

            return_item_id = return_item_cursor.lastrowid

            # Find the original batches used for this sale.
            # Subtract quantities already returned to each batch.
            original_allocations = connection.execute("""
                SELECT
                    allocations.id,
                    allocations.batch_id,
                    allocations.quantity,
                    batches.remaining_quantity,
                    COALESCE(previous.quantity, 0)
                        AS previously_returned
                FROM sale_item_batch_allocations allocations
                JOIN inventory_batches batches
                    ON allocations.batch_id = batches.id
                LEFT JOIN (
                    SELECT
                        sale_item_batch_allocation_id,
                        SUM(quantity) AS quantity
                    FROM sales_return_batch_allocations
                    GROUP BY sale_item_batch_allocation_id
                ) previous
                    ON previous.sale_item_batch_allocation_id =
                       allocations.id
                WHERE allocations.sale_item_id = ?
                ORDER BY allocations.id ASC
            """, (sale_item_id,)).fetchall()

            # Restore quantities to their original batches
            if original_allocations:

                quantity_to_restore = quantity

                for allocation in original_allocations:

                    available_to_restore = (
                        allocation["quantity"]
                        - allocation["previously_returned"]
                    )

                    if available_to_restore <= 0:
                        continue

                    restore_now = min(
                        quantity_to_restore,
                        available_to_restore
                    )

                    if restore_now <= 0:
                        continue

                    # Restore stock to original batch
                    connection.execute("""
                        UPDATE inventory_batches
                        SET remaining_quantity =
                            remaining_quantity + ?
                        WHERE id = ?
                    """, (
                        restore_now,
                        allocation["batch_id"]
                    ))

                    # Record which original batch was restored
                    connection.execute("""
                        INSERT INTO sales_return_batch_allocations (
                            return_item_id,
                            sale_item_batch_allocation_id,
                            batch_id,
                            quantity
                        )
                        VALUES (?, ?, ?, ?)
                    """, (
                        return_item_id,
                        allocation["id"],
                        allocation["batch_id"],
                        restore_now
                    ))

                    quantity_to_restore -= restore_now

                    if quantity_to_restore == 0:
                        break

                if quantity_to_restore > 0:
                    raise ValueError(
                        "The original batch allocation records "
                        "do not contain enough quantity to process "
                        "this return. No changes were saved."
                    )

            else:
                # Legacy sales without batch allocation records:
                # restore into an unknown-expiry batch.
                connection.execute("""
                    INSERT INTO inventory_batches (
                        product_id,
                        initial_quantity,
                        remaining_quantity,
                        expiry_date
                    )
                    VALUES (?, ?, ?, NULL)
                """, (
                    sale_item["product_id"],
                    quantity,
                    quantity
                ))

            # Update total product stock
            connection.execute("""
                UPDATE products
                SET quantity = quantity + ?
                WHERE id = ?
            """, (
                quantity,
                sale_item["product_id"]
            ))

            # Record stock movement
            connection.execute("""
                INSERT INTO stock_movements (
                    product_id,
                    movement_type,
                    quantity,
                    notes
                )
                VALUES (?, 'adjustment', ?, ?)
            """, (
                sale_item["product_id"],
                quantity,
                f"Sales return #{return_id} for sale #{sale_id}"
            ))

            connection.commit()

            log_activity(
                "SALES RETURN",
                f"Return #{return_id} for sale #{sale_id}. "
                f"Product: {sale_item['product_name']}. "
                f"Quantity: {quantity}. "
                f"Refund: KSh {refund_amount:.2f}. "
                f"Reason: {return_reason}"
            )

            flash(
                f"Return #{return_id} processed successfully! "
                f"Refund amount: KSh {refund_amount:.2f}. "
                "Stock has been restored to its original batch.",
                "success"
            )

        except (ValueError, TypeError) as error:
            connection.rollback()
            flash(str(error), "error")

        except Exception:
            connection.rollback()
            app.logger.exception("Sales return processing failed")
            flash(
                "Return could not be processed. "
                "Please check the application error log.",
                "error"
            )

        finally:
            connection.close()

        return redirect(url_for("sales_returns"))

    try:
        # Load original sales
        available_sales = connection.execute("""
            SELECT
                sales.id,
                sales.sale_date,
                sales.total_amount,
                customers.customer_name
            FROM sales
            LEFT JOIN customers
                ON sales.customer_id = customers.id
            ORDER BY sales.id DESC
        """).fetchall()

        # Load products with quantities still eligible for return
        available_items = connection.execute("""
            SELECT
                sale_items.id,
                sale_items.sale_id,
                sale_items.quantity,
                sale_items.selling_price,
                products.product_name,
                (
                    sale_items.quantity -
                    COALESCE((
                        SELECT SUM(sri.quantity)
                        FROM sales_return_items sri
                        WHERE sri.sale_item_id = sale_items.id
                    ), 0)
                ) AS remaining_quantity
            FROM sale_items
            JOIN products
                ON sale_items.product_id = products.id
            WHERE sale_items.quantity >
                COALESCE((
                    SELECT SUM(sri.quantity)
                    FROM sales_return_items sri
                    WHERE sri.sale_item_id = sale_items.id
                ), 0)
            ORDER BY sale_items.sale_id DESC
        """).fetchall()

        # Load return history
        return_history = connection.execute("""
            SELECT *
            FROM sales_returns
            ORDER BY id DESC
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "sales_returns.html",
        sales=available_sales,
        sale_items=available_items,
        returns=return_history
    )


@app.route("/sales/<int:sale_id>/receipt")
@login_required
def sales_receipt(sale_id):

    connection = get_connection()

    try:
        sale = connection.execute("""
            SELECT
                sales.*,
                customers.customer_name AS customer_name
            FROM sales
            LEFT JOIN customers
                ON sales.customer_id = customers.id
            WHERE sales.id = ?
        """, (sale_id,)).fetchone()

        if sale is None:
            return "Sale not found", 404

        items = connection.execute("""
            SELECT
                products.product_name AS product_name,
                sale_items.quantity,
                sale_items.selling_price AS unit_price,
                sale_items.subtotal
            FROM sale_items
            JOIN products
                ON sale_items.product_id = products.id
            WHERE sale_items.sale_id = ?
        """, (sale_id,)).fetchall()

        business = connection.execute("""
            SELECT *
            FROM business_settings
            WHERE id = 1
        """).fetchone()

        return render_template(
            "receipt.html",
            sale=sale,
            items=items,
            business=business
        )

    finally:
        connection.close()


# ==========================================
# FINANCIAL REPORTS
# ==========================================


@app.route("/reports")
@owner_required
def reports():

    connection = get_connection()

    try:

        # Helper function for calculating sales performance
        def calculate_period_report(condition):

            sales_data = connection.execute(f"""
                SELECT
                    COUNT(*) AS transactions,
                    COALESCE(SUM(total_amount), 0) AS revenue,
                    COALESCE(SUM(total_cost), 0) AS cost,
                    COALESCE(SUM(gross_profit), 0) AS profit
                FROM sales
                WHERE {condition}
            """).fetchone()

            refund_data = connection.execute(f"""
                SELECT
                    COALESCE(SUM(refund_amount), 0) AS refunds,
                    COALESCE(SUM(
                        sales_return_items.quantity *
                        sale_items.unit_cost
                    ), 0) AS returned_cost
                FROM sales_returns
                JOIN sales_return_items
                    ON sales_returns.id = sales_return_items.return_id
                JOIN sale_items
                    ON sales_return_items.sale_item_id = sale_items.id
                WHERE {condition.replace('sale_date', 'sales_returns.return_date')}
            """).fetchone()

            revenue = (
                sales_data["revenue"] - refund_data["refunds"]
            )

            cost = (
                sales_data["cost"] - refund_data["returned_cost"]
            )

            profit = revenue - cost

            return {
                "transactions": sales_data["transactions"],
                "revenue": revenue,
                "cost": cost,
                "profit": profit,
                "refunds": refund_data["refunds"]
            }

        # Today's performance
        daily_report = calculate_period_report(
            "date(sale_date, 'localtime') = date('now', 'localtime')"
        )

        # Last seven days
        weekly_report = calculate_period_report(
            "date(sale_date, 'localtime') >= "
            "date('now', 'localtime', '-6 days') "
            "AND date(sale_date, 'localtime') <= date('now', 'localtime')"
        )

        # Current month
        monthly_report = calculate_period_report(
            "strftime('%Y-%m', sale_date, 'localtime') = "
            "strftime('%Y-%m', 'now', 'localtime')"
        )

        # Best-selling products, accounting for returns
        top_products = connection.execute("""
            SELECT
                products.product_name,
                COALESCE(SUM(sale_items.quantity), 0)
                    - COALESCE(SUM(returned.quantity), 0)
                    AS net_quantity,

                COALESCE(SUM(sale_items.subtotal), 0)
                    - COALESCE(SUM(returned.refund_total), 0)
                    AS net_revenue

            FROM products

            JOIN sale_items
                ON products.id = sale_items.product_id

            LEFT JOIN (
                SELECT
                    sale_item_id,
                    SUM(quantity) AS quantity,
                    SUM(refund_total) AS refund_total
                FROM sales_return_items
                GROUP BY sale_item_id
            ) AS returned
                ON sale_items.id = returned.sale_item_id

            GROUP BY products.id

            ORDER BY net_quantity DESC

            LIMIT 5
        """).fetchall()

        # Top customers by net spending
        top_customers = connection.execute("""
            SELECT
                COALESCE(
                    customers.customer_name,
                    'Walk-in Customer'
                ) AS customer_name,

                COUNT(sales.id) AS transactions,

                COALESCE(SUM(sales.total_amount), 0)
                    - COALESCE(SUM(return_totals.refunds), 0)
                    AS total_spent

            FROM sales

            LEFT JOIN customers
                ON sales.customer_id = customers.id

            LEFT JOIN (
                SELECT
                    sale_id,
                    SUM(refund_amount) AS refunds
                FROM sales_returns
                GROUP BY sale_id
            ) AS return_totals
                ON sales.id = return_totals.sale_id

            GROUP BY
                sales.customer_id,
                customers.customer_name

            ORDER BY total_spent DESC

            LIMIT 5
        """).fetchall()

        # Inventory valuation
        inventory_summary = connection.execute("""
            SELECT
                COUNT(*) AS total_products,

                COALESCE(SUM(quantity), 0) AS total_units,

                COALESCE(
                    SUM(quantity * buying_price), 0
                ) AS stock_cost_value,

                COALESCE(
                    SUM(quantity * selling_price), 0
                ) AS stock_selling_value,

                COALESCE(
                    SUM(
                        CASE
                            WHEN quantity <= low_stock_limit
                            THEN 1
                            ELSE 0
                        END
                    ), 0
                ) AS low_stock_count

            FROM products
               """).fetchone()

        # Expected gross profit from current inventory
        expected_inventory_profit = (
            inventory_summary["stock_selling_value"]
            - inventory_summary["stock_cost_value"]
        )

        # Detailed inventory valuation by product
        inventory_valuation = connection.execute("""
            SELECT
                product_name,
                quantity,
                buying_price,
                selling_price,

                quantity * buying_price
                    AS investment_value,

                quantity * selling_price
                    AS potential_sales_value,

                quantity * (selling_price - buying_price)
                    AS expected_gross_profit

            FROM products

            ORDER BY investment_value DESC
        """).fetchall()

        # Low-stock products
        low_stock_products = connection.execute("""
            SELECT
                product_name,
                quantity,
                low_stock_limit
            FROM products
            WHERE quantity <= low_stock_limit
            ORDER BY quantity ASC
            LIMIT 10
        """).fetchall()

        # Expenses grouped by category for current month
        expenses_by_category = connection.execute("""
            SELECT
                category,
                COUNT(*) AS expense_count,
                SUM(amount) AS total_amount

            FROM expenses

            WHERE strftime('%Y-%m', expense_date)
                  = strftime('%Y-%m', 'now', 'localtime')

            GROUP BY category

            ORDER BY total_amount DESC
        """).fetchall()

        # Total expenses for current month
        monthly_expenses = connection.execute("""
            SELECT COALESCE(SUM(amount), 0)
            FROM expenses
            WHERE strftime('%Y-%m', expense_date)
                  = strftime('%Y-%m', 'now', 'localtime')
        """).fetchone()[0]

        # Net profit after monthly expenses
        monthly_net_profit = (
            monthly_report["profit"] - monthly_expenses
        )

    finally:
        connection.close()

    return render_template(
        "reports.html",
        daily=daily_report,
        weekly=weekly_report,
        monthly=monthly_report,
        top_products=top_products,
        top_customers=top_customers,
        inventory=inventory_summary,
        expected_inventory_profit=expected_inventory_profit,
        inventory_valuation=inventory_valuation,
        low_stock_products=low_stock_products,
        expenses_by_category=expenses_by_category,
        monthly_expenses=monthly_expenses,
        monthly_net_profit=monthly_net_profit
    )



# ==========================================
# SUPPLIER MANAGEMENT
# ==========================================

@app.route("/suppliers", methods=["GET", "POST"])
@login_required
def suppliers():

    connection = get_connection()

    if request.method == "POST":

        supplier_name = request.form.get(
            "supplier_name", ""
        ).strip()

        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        address = request.form.get("address", "").strip()

        if not supplier_name:
            flash("Supplier name is required.", "error")

        else:
            try:
                connection.execute("""
                    INSERT INTO suppliers (
                        supplier_name, phone, email, address
                    )
                    VALUES (?, ?, ?, ?)
                """, (supplier_name, phone, email, address))

                connection.commit()

                log_activity(
                    "SUPPLIER REGISTRATION",
                    f"Registered supplier: {supplier_name}."
                )

                flash("Supplier registered successfully!", "success")

            except Exception as error:
                connection.rollback()
                flash(str(error), "error")

        connection.close()
        return redirect(url_for("suppliers"))

    try:
        supplier_list = connection.execute("""
            SELECT
                suppliers.*,
                COUNT(purchases.id) AS total_orders,
                COALESCE(SUM(purchases.total_cost), 0) AS total_spent
            FROM suppliers
            LEFT JOIN purchases ON suppliers.id = purchases.supplier_id
            GROUP BY suppliers.id
            ORDER BY suppliers.supplier_name
        """).fetchall()

    finally:
        connection.close()

    return render_template("suppliers.html", suppliers=supplier_list)


# ==========================================
# USER MANAGEMENT
# ==========================================

@app.route("/users", methods=["GET", "POST"])
@owner_required
def users():

    connection = get_connection()

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or len(password) < 8:
            flash(
                "Enter a username and a password of at least 8 characters.",
                "error"
            )

        else:
            try:
                password_hash = generate_password_hash(password)

                connection.execute("""
                    INSERT INTO users (username, password_hash, role)
                    VALUES (?, ?, 'employee')
                """, (username, password_hash))

                connection.commit()

                log_activity(
                    "EMPLOYEE REGISTRATION",
                    f"Created employee account: {username}."
                )

                flash(
                    "Employee account created successfully!",
                    "success"
                )

            except Exception:
                connection.rollback()
                flash(
                    "Username already exists or registration failed.",
                    "error"
                )

        connection.close()
        return redirect(url_for("users"))

    try:
        user_list = connection.execute("""
            SELECT id, username, role, created_at, is_active
            FROM users
            ORDER BY id DESC
        """).fetchall()

    finally:
        connection.close()

    return render_template("users.html", users=user_list)


# ==========================================
# ACTIVATE / DEACTIVATE EMPLOYEE ACCOUNTS
# ==========================================

@app.route("/toggle-user/<int:user_id>", methods=["POST"])
@owner_required
def toggle_user(user_id):

    connection = get_connection()

    try:
        user = connection.execute("""
            SELECT id, username, role, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if user is None:
            flash("User account not found.", "error")

        elif user["role"] == "owner":
            flash("Owner accounts cannot be deactivated here.", "error")

        else:
            new_status = 0 if user["is_active"] else 1

            connection.execute("""
                UPDATE users
                SET is_active = ?
                WHERE id = ?
            """, (new_status, user_id))

            connection.commit()

            if new_status == 1:
                action = "EMPLOYEE ACTIVATED"
                description = f"Activated employee account: {user['username']}."
                flash(f"{user['username']} has been activated.", "success")

            else:
                action = "EMPLOYEE DEACTIVATED"
                description = f"Deactivated employee account: {user['username']}."
                flash(f"{user['username']} has been deactivated.", "success")

            log_activity(action, description)

    except Exception:
        connection.rollback()
        flash("Unable to update account status.", "error")

    finally:
        connection.close()

    return redirect(url_for("users"))
@app.route("/activity-logs")
@owner_required
def activity_logs():

    connection = get_connection()

    try:
        activities = connection.execute("""
            SELECT
                id,
                user_id,
                username,
                action,
                description,
                activity_date
            FROM activity_logs
            ORDER BY id DESC
            LIMIT 500
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "activity_logs.html",
        activities=activities
    )
@app.route("/stock-movements")
@login_required
def stock_movements():

    connection = get_connection()

    try:
        movements = connection.execute("""
            SELECT
                stock_movements.*,
                products.product_name
            FROM stock_movements
            LEFT JOIN products
                ON stock_movements.product_id = products.id
            ORDER BY stock_movements.id DESC
            LIMIT 500
        """).fetchall()

    finally:
        connection.close()

    return render_template(
        "stock_movements.html",
        movements=movements
    )

@app.route("/expiry-monitor")
@login_required
def expiry_monitor():

    connection = get_connection()

    try:
        batches = connection.execute("""
            SELECT
                inventory_batches.id,
                inventory_batches.product_id,
                inventory_batches.initial_quantity,
                inventory_batches.remaining_quantity,
                inventory_batches.expiry_date,
                inventory_batches.created_at,
                products.product_name,
                CAST(
                    julianday(inventory_batches.expiry_date)
                    - julianday(date('now'))
                    AS INTEGER
                ) AS days_until_expiry
            FROM inventory_batches
            JOIN products
                ON inventory_batches.product_id = products.id
            WHERE inventory_batches.remaining_quantity > 0
            ORDER BY
                CASE
                    WHEN inventory_batches.expiry_date IS NULL
                    THEN 1
                    ELSE 0
                END,
                inventory_batches.expiry_date ASC
        """).fetchall()

        expired_count = sum(
            1 for batch in batches
            if batch["days_until_expiry"] is not None
            and batch["days_until_expiry"] < 0
        )

        expiring_7_days = sum(
            1 for batch in batches
            if batch["days_until_expiry"] is not None
            and 0 <= batch["days_until_expiry"] <= 7
        )

        expiring_30_days = sum(
            1 for batch in batches
            if batch["days_until_expiry"] is not None
            and 8 <= batch["days_until_expiry"] <= 30
        )

        unknown_expiry = sum(
            1 for batch in batches
            if batch["expiry_date"] is None
        )

        safe_batches = sum(
            1 for batch in batches
            if batch["days_until_expiry"] is not None
            and batch["days_until_expiry"] > 30
        )

    finally:
        connection.close()

    return render_template(
        "expiry_monitor.html",
        batches=batches,
        expired_count=expired_count,
        expiring_7_days=expiring_7_days,
        expiring_30_days=expiring_30_days,
        unknown_expiry=unknown_expiry,
        safe_batches=safe_batches
    )

@app.route("/inventory-ageing")
@login_required
def inventory_ageing():

    connection = get_connection()

    try:
        batches = connection.execute("""
            SELECT
                inventory_batches.id,
                inventory_batches.initial_quantity,
                inventory_batches.remaining_quantity,
                inventory_batches.created_at,
                products.product_name,

                CAST(
                    julianday(date('now'))
                    - julianday(date(inventory_batches.created_at))
                    AS INTEGER
                ) AS age_days

            FROM inventory_batches

            JOIN products
                ON inventory_batches.product_id = products.id

            WHERE inventory_batches.remaining_quantity > 0

            ORDER BY age_days DESC
        """).fetchall()

        new_stock = sum(
            batch["remaining_quantity"]
            for batch in batches
            if 0 <= batch["age_days"] <= 30
        )

        moderate_stock = sum(
            batch["remaining_quantity"]
            for batch in batches
            if 31 <= batch["age_days"] <= 60
        )

        old_stock = sum(
            batch["remaining_quantity"]
            for batch in batches
            if 61 <= batch["age_days"] <= 90
        )

        very_old_stock = sum(
            batch["remaining_quantity"]
            for batch in batches
            if batch["age_days"] > 90
        )

    finally:
        connection.close()

    return render_template(
        "inventory_ageing.html",
        batches=batches,
        new_stock=new_stock,
        moderate_stock=moderate_stock,
        old_stock=old_stock,
        very_old_stock=very_old_stock
    )

@app.route("/stock-valuation")
@owner_required
def stock_valuation():

    connection = get_connection()

    try:
        products = connection.execute("""
            SELECT
                id,
                product_name,
                quantity,
                buying_price,
                selling_price,

                ROUND(quantity * buying_price, 2)
                    AS stock_cost_value,

                ROUND(quantity * selling_price, 2)
                    AS potential_sales_value,

                ROUND(
                    quantity * (selling_price - buying_price),
                    2
                ) AS potential_profit

            FROM products
            ORDER BY stock_cost_value DESC
        """).fetchall()

        summary = connection.execute("""
            SELECT
                COALESCE(SUM(quantity), 0)
                    AS total_units,

                COALESCE(SUM(quantity * buying_price), 0)
                    AS total_cost_value,

                COALESCE(SUM(quantity * selling_price), 0)
                    AS total_sales_value,

                COALESCE(
                    SUM(quantity * (selling_price - buying_price)),
                    0
                ) AS potential_profit

            FROM products
        """).fetchone()

    finally:
        connection.close()

    return render_template(
        "stock_valuation.html",
        products=products,
        summary=summary
    )


@app.route("/inventory-adjustments", methods=["GET", "POST"])
@owner_required
def inventory_adjustments():

    connection = get_connection()

    try:

        if request.method == "POST":

            try:
                product_id = int(request.form.get("product_id", ""))
                quantity = int(request.form.get("quantity", ""))
            except (ValueError, TypeError):
                flash("Please enter valid product and quantity details.", "error")
                return redirect(url_for("inventory_adjustments"))

            adjustment_type = request.form.get("adjustment_type")
            reason = request.form.get("reason", "").strip()

            if quantity <= 0:
                flash("Adjustment quantity must be greater than zero.", "error")
                return redirect(url_for("inventory_adjustments"))

            if adjustment_type not in ["increase", "decrease"]:
                flash("Invalid adjustment type.", "error")
                return redirect(url_for("inventory_adjustments"))

            if not reason:
                flash("Please provide a reason for the adjustment.", "error")
                return redirect(url_for("inventory_adjustments"))

            connection.execute("BEGIN IMMEDIATE")

            product = connection.execute("""
                SELECT *
                FROM products
                WHERE id = ?
            """, (product_id,)).fetchone()

            if product is None:
                raise ValueError("Selected product was not found.")

            current_quantity = product["quantity"]
            batch_total = connection.execute("""
             SELECT COALESCE(SUM(remaining_quantity), 0)
             FROM inventory_batches
             WHERE product_id = ?
             """, (product_id,)).fetchone()[0]

            if batch_total != current_quantity:
             raise ValueError(
            "Stock records do not match inventory batches. "
             "Please resolve the discrepancy before adjusting stock."
    )
            if adjustment_type == "increase":

                new_quantity = current_quantity + quantity

                # Create a new batch with unknown expiry
                connection.execute("""
                    INSERT INTO inventory_batches (
                        product_id,
                        initial_quantity,
                        remaining_quantity,
                        expiry_date
                    )
                    VALUES (?, ?, ?, NULL)
                """, (
                    product_id,
                    quantity,
                    quantity
                ))

                movement_quantity = quantity
                description = f"Stock increased by {quantity}: {reason}"

            else:

                # Check available batch stock
                batches = connection.execute("""
                    SELECT *
                    FROM inventory_batches
                    WHERE product_id = ?
                    AND remaining_quantity > 0
                    ORDER BY
                        CASE
                            WHEN expiry_date IS NULL THEN 1
                            ELSE 0
                        END,
                        expiry_date ASC,
                        id ASC
                """, (product_id,)).fetchall()

                batch_stock = sum(
                    batch["remaining_quantity"]
                    for batch in batches
                )

                if quantity > current_quantity:
                    raise ValueError("Insufficient product stock.")

                if quantity > batch_stock:
                    raise ValueError(
                        "Batch stock does not match product stock. "
                        "Please contact the owner."
                    )

                quantity_to_remove = quantity

                # Deduct stock using FEFO
                for batch in batches:

                    if quantity_to_remove <= 0:
                        break

                    amount = min(
                        batch["remaining_quantity"],
                        quantity_to_remove
                    )

                    connection.execute("""
                        UPDATE inventory_batches
                        SET remaining_quantity = remaining_quantity - ?
                        WHERE id = ?
                    """, (
                        amount,
                        batch["id"]
                    ))

                    quantity_to_remove -= amount

                new_quantity = current_quantity - quantity
                movement_quantity = -quantity
                description = f"Stock decreased by {quantity}: {reason}"

            # Update total product stock
            connection.execute("""
                UPDATE products
                SET quantity = ?
                WHERE id = ?
            """, (
                new_quantity,
                product_id
            ))

            # Record the adjustment
            connection.execute("""
                INSERT INTO stock_movements (
                    product_id,
                    movement_type,
                    quantity,
                    notes
                )
                VALUES (?, 'adjustment', ?, ?)
            """, (
                product_id,
                movement_quantity,
                description
            ))

            connection.commit()

            product_name = product["product_name"]

            log_activity(
                "INVENTORY ADJUSTMENT",
                f"{product_name}: {description}. "
                f"New stock: {new_quantity}"
            )

            flash(
                f"Stock adjustment completed for {product_name}. "
                f"New stock quantity: {new_quantity}.",
                "success"
            )

            return redirect(url_for("inventory_adjustments"))

        products = connection.execute("""
            SELECT id, product_name, quantity
            FROM products
            ORDER BY product_name
        """).fetchall()

    except ValueError as error:
        connection.rollback()
        flash(str(error), "error")
        return redirect(url_for("inventory_adjustments"))

    except Exception:
        connection.rollback()
        app.logger.exception("Inventory adjustment failed")
        flash("Unable to complete the stock adjustment.", "error")
        return redirect(url_for("inventory_adjustments"))

    finally:
        connection.close()

    return render_template(
        "inventory_adjustments.html",
        products=products
    )

@app.route("/expenses", methods=["GET", "POST"])
@owner_required
def expenses():

    connection = get_connection()

    try:

        if request.method == "POST":

            expense_name = request.form.get("expense_name", "").strip()
            category = request.form.get("category", "").strip()
            amount = request.form.get("amount", "")
            description = request.form.get("description", "").strip()
            expense_date = request.form.get("expense_date", "")

            if not expense_name or not category or not expense_date:
                flash("Please fill in all required fields.", "error")
                return redirect(url_for("expenses"))

            try:
                amount = float(amount)
            except (ValueError, TypeError):
                flash("Please enter a valid expense amount.", "error")
                return redirect(url_for("expenses"))

            if amount <= 0:
                flash("Expense amount must be greater than zero.", "error")
                return redirect(url_for("expenses"))

            connection.execute("""
                INSERT INTO expenses (
                    expense_name,
                    category,
                    amount,
                    description,
                    expense_date
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                expense_name,
                category,
                amount,
                description,
                expense_date
            ))

            connection.commit()

            log_activity(
                "EXPENSE RECORDED",
                f"{expense_name}: KSh {amount:,.2f} ({category})"
            )

            flash("Expense recorded successfully.", "success")

            return redirect(url_for("expenses"))

        expense_records = connection.execute("""
            SELECT *
            FROM expenses
            ORDER BY expense_date DESC, id DESC
        """).fetchall()

        total_expenses = connection.execute("""
            SELECT COALESCE(SUM(amount), 0)
            FROM expenses
        """).fetchone()[0]

    finally:
        connection.close()

    return render_template(
        "expenses.html",
        expenses=expense_records,
        total_expenses=total_expenses
    )

@app.route("/profit-loss")
@owner_required
def profit_loss():

    connection = get_connection()

    try:

        # Default reporting period: beginning of this month to today
        dates = connection.execute("""
            SELECT
                date('now', 'start of month') AS start_date,
                date('now') AS end_date
        """).fetchone()

        start_date = request.args.get(
            "start_date", dates["start_date"]
        )

        end_date = request.args.get(
            "end_date", dates["end_date"]
        )

        # Get sales totals for the selected period
        sales = connection.execute("""
            SELECT
                COALESCE(SUM(total_amount), 0) AS revenue,
                COALESCE(SUM(total_cost), 0) AS cost_of_goods_sold,
                COUNT(*) AS number_of_sales
            FROM sales
            WHERE date(sale_date) BETWEEN ? AND ?
        """, (start_date, end_date)).fetchone()

        # Get expenses for the selected period
        expenses = connection.execute("""
            SELECT
                COALESCE(SUM(amount), 0) AS total_expenses
            FROM expenses
            WHERE expense_date BETWEEN ? AND ?
        """, (start_date, end_date)).fetchone()

        revenue = sales["revenue"]
        cost_of_goods_sold = sales["cost_of_goods_sold"]
        total_expenses = expenses["total_expenses"]

        gross_profit = revenue - cost_of_goods_sold
        net_profit = gross_profit - total_expenses

    finally:
        connection.close()

    return render_template(
        "profit_loss.html",
        start_date=start_date,
        end_date=end_date,
        revenue=revenue,
        cost_of_goods_sold=cost_of_goods_sold,
        gross_profit=gross_profit,
        total_expenses=total_expenses,
        net_profit=net_profit,
        number_of_sales=sales["number_of_sales"]
    )


@app.route("/customers", methods=["GET", "POST"])
@owner_required
def customers():

    connection = get_connection()

    try:

        if request.method == "POST":

            customer_name = request.form.get(
                "customer_name", ""
            ).strip()

            phone = request.form.get("phone", "").strip()
            email = request.form.get("email", "").strip()
            address = request.form.get("address", "").strip()

            if not customer_name:
                flash("Customer name is required.", "error")
                return redirect(url_for("customers"))

            try:
                connection.execute("""
                    INSERT INTO customers (
                        customer_name,
                        phone,
                        email,
                        address
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    customer_name,
                    phone or None,
                    email or None,
                    address or None
                ))

                connection.commit()

            except sqlite3.IntegrityError:
                flash(
                    "This phone number is already registered.",
                    "error"
                )
                return redirect(url_for("customers"))

            log_activity(
                "CUSTOMER REGISTERED",
                f"New customer registered: {customer_name}"
            )

            flash("Customer registered successfully.", "success")

            return redirect(url_for("customers"))

        search = request.args.get("search", "").strip()

        # Customer records with spending statistics
        customer_records = connection.execute("""
            SELECT
                customers.*,
                COUNT(sales.id) AS total_purchases,
                COALESCE(SUM(sales.total_amount), 0) AS total_spent
            FROM customers
            LEFT JOIN sales
                ON customers.id = sales.customer_id
            WHERE customers.customer_name LIKE ?
               OR customers.phone LIKE ?
            GROUP BY customers.id
            ORDER BY customers.customer_name
        """, (
            f"%{search}%",
            f"%{search}%"
        )).fetchall()

        total_customers = connection.execute("""
            SELECT COUNT(*) FROM customers
        """).fetchone()[0]

        # Overall registered-customer sales statistics
        customer_statistics = connection.execute("""
            SELECT
                COUNT(*) AS total_transactions,
                COALESCE(SUM(total_amount), 0) AS total_revenue
            FROM sales
            WHERE customer_id IS NOT NULL
        """).fetchone()

    finally:
        connection.close()

    return render_template(
        "customers.html",
        customers=customer_records,
        total_customers=total_customers,
        search=search,
        customer_statistics=customer_statistics
    )

@app.route("/customers/<int:customer_id>")
@owner_required
def customer_details(customer_id):

    connection = get_connection()

    try:
        # Get customer information
        customer = connection.execute("""
            SELECT *
            FROM customers
            WHERE id = ?
        """, (customer_id,)).fetchone()

        if customer is None:
            flash("Customer not found.", "error")
            return redirect(url_for("customers"))

        # Calculate customer statistics
        statistics = connection.execute("""
            SELECT
                COUNT(*) AS total_purchases,
                COALESCE(SUM(total_amount), 0) AS total_spent,
                COALESCE(SUM(total_cost), 0) AS total_cost
            FROM sales
            WHERE customer_id = ?
        """, (customer_id,)).fetchone()

        # Retrieve customer's purchase history
        purchase_history = connection.execute("""
            SELECT
                sales.id AS sale_id,
                sales.sale_date,
                products.product_name,
                sale_items.quantity,
                sale_items.selling_price,
                sale_items.subtotal,
                sales.total_amount,
                sales.gross_profit
            FROM sales
            JOIN sale_items
                ON sales.id = sale_items.sale_id
            JOIN products
                ON sale_items.product_id = products.id
            WHERE sales.customer_id = ?
            ORDER BY sales.id DESC
        """, (customer_id,)).fetchall()

    finally:
        connection.close()

    return render_template(
        "customer_details.html",
        customer=customer,
        statistics=statistics,
        purchases=purchase_history
    )


# ==========================================
# APPLICATION STARTUP
# ==========================================
@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():

    connection = get_connection()

    try:

        if request.method == "POST":

            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")

            user = connection.execute("""
                SELECT *
                FROM users
                WHERE id = ?
            """, (session["user_id"],)).fetchone()

            if not check_password_hash(user["password_hash"], current_password):

                flash("Current password is incorrect.", "error")

            elif len(new_password) < 8:

                flash("New password must contain at least 8 characters.", "error")

            elif new_password != confirm_password:

                flash("New passwords do not match.", "error")

            else:

                hashed_password = generate_password_hash(new_password)

                connection.execute("""
                 UPDATE users
                 SET password_hash = ?
                 WHERE id = ?
             """, (hashed_password, session["user_id"]))
                connection.commit()

                log_activity(
                    "PASSWORD CHANGED",
                    "User changed their account password."
                )

                flash("Password changed successfully!", "success")

                return redirect(url_for("dashboard"))

        return render_template("change_password.html")

    finally:
        connection.close()
@app.route("/login-security")
@owner_required
def login_security():

    connection = get_connection()

    try:

        security_users = connection.execute("""
            SELECT
                id,
                username,
                role,
                failed_login_attempts,
                locked_until,
                is_active
            FROM users
            WHERE failed_login_attempts > 0
               OR locked_until IS NOT NULL
            ORDER BY locked_until DESC
        """).fetchall()

        return render_template(
            "login_security.html",
            security_users=security_users
        )

    finally:
        connection.close()  

@app.route("/unlock-account/<int:user_id>", methods=["POST"])
@owner_required
def unlock_account(user_id):

    connection = get_connection()

    try:

        user = connection.execute("""
            SELECT id, username, role
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if not user:
            flash("User account not found.", "error")
            return redirect(url_for("login_security"))

        connection.execute("""
            UPDATE users
            SET failed_login_attempts = 0,
                locked_until = NULL
            WHERE id = ?
        """, (user_id,))

        connection.commit()

        log_activity(
            "ACCOUNT UNLOCKED",
            f"Owner manually unlocked account: {user['username']}."
        )

        flash(
            f"Account for {user['username']} has been unlocked.",
            "success"
        )

    finally:
        connection.close()

    return redirect(url_for("login_security"))

if __name__ == "__main__":
    initialize_database()
    app.run(debug=True)
