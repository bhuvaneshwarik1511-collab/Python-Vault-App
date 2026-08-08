from flask import Flask, render_template, request, session, redirect, url_for, flash
import os
import json
import base64
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet

app = Flask(__name__)
# Secret key is required for Flask sessions and flash messages
app.secret_key = "replace_this_with_a_random_secret_string"

# --- Crypto Logic ---
def generate_key(master_password):
    if not os.path.exists("salt.key"):
        salt = os.urandom(16)
        with open("salt.key", "wb") as f:
            f.write(salt)
    else:
        with open("salt.key", "rb") as f:
            salt = f.read()
            
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode())).decode()

# --- Web Routes ---
@app.route('/')
def index():
    # If the user hasn't logged in, show the login screen
    if 'key' not in session:
        return render_template('index.html', logged_in=False)
    # If they are logged in, show the vault dashboard
    return render_template('index.html', logged_in=True, search_results=None)

@app.route('/login', methods=['POST'])
def login():
    master_pwd = request.form.get('master_password')
    # Generate the key and save it to the browser session
    session['key'] = generate_key(master_pwd)
    return redirect(url_for('index'))

@app.route('/logout')
def logout():
    session.pop('key', None) # Remove the key from the session
    return redirect(url_for('index'))

@app.route('/add', methods=['POST'])
def add_password():
    if 'key' not in session: return redirect(url_for('index'))
    
    website = request.form.get('website')
    username = request.form.get('username')
    password = request.form.get('password')
    
    f = Fernet(session['key'].encode())
    encrypted_password = f.encrypt(password.encode()).decode()

    if os.path.exists("vault.json"):
        with open("vault.json", "r") as file:
            try:
                data = json.load(file)
            except json.JSONDecodeError:
                data = []
    else:
        data = []
        
    data.append({"website": website, "username": username, "password": encrypted_password})
    
    with open("vault.json", "w") as file:
        json.dump(data, file, indent=4)
        
    flash(f"Password for {website} saved successfully!", "success")
    return redirect(url_for('index'))

@app.route('/search', methods=['POST'])
def search_password():
    if 'key' not in session: return redirect(url_for('index'))
    
    search_username = request.form.get('search_username').strip()
    f = Fernet(session['key'].encode())
    results = []
    
    if os.path.exists("vault.json"):
        with open("vault.json", "r") as file:
            try:
                data = json.load(file)
                for entry in data:
                    if entry["username"] == search_username:
                        try:
                            decrypted_pwd = f.decrypt(entry["password"].encode()).decode()
                            results.append({"website": entry["website"], "password": decrypted_pwd})
                        except:
                            flash("Error: Incorrect Master Password or corrupted data.", "error")
                            return redirect(url_for('logout'))
            except json.JSONDecodeError:
                pass
                
    if not results:
        flash(f"No passwords found for '{search_username}'.", "error")
        
    return render_template('index.html', logged_in=True, search_results=results, search_term=search_username)

if __name__ == '__main__':
    # Run the web server
    app.run(debug=True)