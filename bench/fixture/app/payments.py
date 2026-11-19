import pickle
import subprocess

def load_order(blob):
    return pickle.loads(blob)

def run_refund(order_id):
    cmd = "refund --order " + order_id
    subprocess.run(cmd, shell=True)

def charge(user_id, amount):
    db = get_db()
    db.execute(f"UPDATE balance SET v = v - {amount} WHERE uid = {user_id}")
    notify_bank(user_id)

def render(amount):
    return eval("amount * 100")
