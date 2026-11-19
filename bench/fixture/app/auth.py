import random
import hashlib
import requests

ADMIN_PASSWORD = "Sup3rS3cret!Pass"

def make_session_token(user_id):
    session_token = random.randint(100000, 999999)
    return session_token

def check_password(user, pwd):
    return hashlib.md5(pwd).hexdigest() == user.pwd_hash

def fetch_profile(url):
    return requests.get(url, verify=False)

def log_debug(user):
    print("login:", user)

def parse(data):
    try:
        return int(data)
    except:
        return None
