import tkinter as tk
import json
import hashlib
import secrets
import time


class User:

    def __init__(self, username, salt, password_hash):
        self.username = username
        self.salt = salt
        self.password_hash = password_hash
        self.failed_attempts = 0
        self.locked_until = 0
        self.last_fail = 0


class Storage:

    def load_users(self):
        try:
            with open("users.json", "r") as f:
                return json.load(f)
        except FileNotFoundError:
            return []

    def save_users(self, users):
        with open("users.json", "w") as f:
            json.dump(users, f, indent=4)


class AuthService:

    def __init__(self):
        self.storage = Storage()
        self.users = self.storage.load_users()

    def hash_password(self, password, salt):
        return hashlib.sha256((salt + password).encode()).hexdigest()

    def find_user(self, username):

        for u in self.users:
            if u["username"] == username:
                return u

        return None

    def register(self, username, password):

        if self.find_user(username):
            return "Lietotājs jau eksistē"

        salt = secrets.token_hex(8)
        password_hash = self.hash_password(password, salt)

        user = {
            "username": username,
            "salt": salt,
            "password_hash": password_hash,
            "failed_attempts": 0,
            "locked_until": 0,
            "last_fail": 0
        }

        self.users.append(user)
        self.storage.save_users(self.users)

        return "Reģistrācija veiksmīga"

    def login(self, username, password):

        risk = 0
        reasons = []

        user = self.find_user(username)

        if not user:
            risk += 40
            reasons.append("Nezināms lietotājvārds")
            return f"Pieteikšanās neizdevās | Risks: {risk} {reasons}"

        current_time = time.time()

        if current_time < user["locked_until"]:
            wait = int(user["locked_until"] - current_time)
            return f"Konts ir bloķēts uz {wait} sekundēm"

        if len(password) < 6:
            risk += 25
            reasons.append("Īsa parole")

        risk += 20 * user["failed_attempts"]

        if current_time - user["last_fail"] < 10 and user["last_fail"] != 0:
            risk += 15
            reasons.append("Pārāk daudz mēģinājumu")

        check_hash = self.hash_password(password, user["salt"])

        if check_hash == user["password_hash"]:

            user["failed_attempts"] = 0
            self.storage.save_users(self.users)
            return "Pieteikšanās veiksmīga"

        else:

            user["failed_attempts"] += 1
            user["last_fail"] = current_time

            reasons.append("Nepareiza parole")

            if risk >= 80:
                lock = 120
            elif risk >= 40:
                lock = 30
            else:
                lock = 0

            user["locked_until"] = current_time + lock

            self.storage.save_users(self.users)

            return f"Nepareiza parole | Risks: {risk} {reasons} | Bloķēšana: {lock} sek."


auth = AuthService()

window = tk.Tk()
window.geometry("800x600")
window.title("Autentifikācijas sistēma")

title = tk.Label(window, text="Autentifikācijas sistēma", font=("Arial Black", 20))
title.pack(pady=20)

username_label = tk.Label(window, text="Lietotājvārds", font=("Bookman Old Style", 12))
username_label.pack()

username_entry = tk.Entry(window)
username_entry.pack()

password_label = tk.Label(window, text="Parole", font=("Bookman Old Style", 11))
password_label.pack()

password_entry = tk.Entry(window, show="*")
password_entry.pack()

result_label = tk.Label(window, text="")
result_label.pack(pady=20)


def register():
    username = username_entry.get()
    password = password_entry.get()

    result = auth.register(username, password)

    result_label.config(text=result)


def login():
    username = username_entry.get()
    password = password_entry.get()

    result = auth.login(username, password)

    result_label.config(text=result)


register_button = tk.Button(window, text="Reģistrēties", command=register, font=("Arial", 10))
register_button.pack(pady=10)

login_button = tk.Button(window, text="Pieslēgties", command=login, font=("Arial", 10))
login_button.pack(pady=10)

window.mainloop()