import os
import json
import base64
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet

# --- Step 5: Key Generation Logic ---
def generate_key(master_password):
    """Derives a secure Fernet key from the master password and a salt."""
    
    # Check if we already have a salt saved
    if not os.path.exists("salt.key"):
        # If not, create 16 random bytes and save it
        salt = os.urandom(16)
        with open("salt.key", "wb") as salt_file:
            salt_file.write(salt)
    else:
        # If it exists, read it
        with open("salt.key", "rb") as salt_file:
            salt = salt_file.read()
    
    # Run PBKDF2 algorithm 480,000 times to stretch the password
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    
    # Combine the master password and salt to create the final key
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return key

# --- Step 6: Add Password Logic ---
def add_password(key):
    """Encrypts and saves a new password to the vault."""
    website = input("Website: ")
    username = input("Username: ")
    password = input("Password: ")

    # Create the Fernet object using our derived key
    f = Fernet(key)
    
    # Encrypt the password (must be converted to bytes first, then decoded to save as a string)
    encrypted_password = f.encrypt(password.encode()).decode()

    # Try to load existing data from vault.json, or start a new list if it doesn't exist
    if os.path.exists("vault.json"):
        with open("vault.json", "r") as file:
            try:
                data = json.load(file)
            except json.JSONDecodeError:
                data = [] # Handle case where file exists but is empty
    else:
        data = []
    
    # Add the new encrypted entry
    data.append({
        "website": website,
        "username": username,
        "password": encrypted_password
    })

    # Save everything back to vault.json
    with open("vault.json", "w") as file:
        json.dump(data, file, indent=4)
        
    print(f"\n[+] Password for {website} saved securely!\n")

# --- Step 7: View Password Logic ---
def view_password(key):
    """Reads and decrypts passwords from the vault based on username."""
    if not os.path.exists("vault.json"):
        print("\n[-] Your vault is empty. Try adding a password first.\n")
        return
    
    f = Fernet(key)
    
    with open("vault.json", "r") as file:
        try:
            data = json.load(file)
        except json.JSONDecodeError:
            print("\n[-] Vault is corrupted or empty.\n")
            return
    
    # Ask the user which username they want to find
    search_username = input("Enter the username to view its password: ").strip()
    
    print("\n--- Search Results ---")
    found = False
    
    # Loop through the vault and only look for matching usernames
    for entry in data:
        if entry["username"] == search_username:
            found = True
            website = entry["website"]
            encrypted_pwd = entry["password"]
            
            try:
                # Unlock the scrambled string back into readable text
                decrypted_pwd = f.decrypt(encrypted_pwd.encode()).decode()
                print(f"Website: {website} | Username: {search_username} | Password: {decrypted_pwd}")
            except Exception:
                # If the master password is wrong, decryption will fail here
                print(f"Website: {website} | Username: {search_username} | [-] ERROR: Incorrect Master Password or corrupted data.")
                
    # If the loop finishes and we never found a match, tell the user
    if not found:
        print(f"[-] No passwords found for username: '{search_username}'.")
    print("----------------------\n")


# --- Step 8: Run the Application ---
if __name__ == "__main__":
    print("=== Welcome to Python Vault ===")
    # Ask for the master password right when the script starts
    master_pwd = input("Enter your Master Password: ")
    
    # Generate the key once to use for the whole session
    fernet_key = generate_key(master_pwd)

    # Simple text menu loop
    while True:
        mode = input("Would you like to add a new password, view existing ones, or quit? (add / view / quit): ").lower().strip()
        
        if mode == "quit":
            print("Closing vault. Goodbye!")
            break
        elif mode == "add":
            add_password(fernet_key)
        elif mode == "view":
            view_password(fernet_key)
        else:
            print("Invalid input. Please type 'add', 'view', or 'quit'.")