import os, subprocess, hashlib, pickle
import requests
from flask import Flask, request, render_template_string
from utils import *

app = Flask(__name__)
SECRET_KEY = "prod-secret-9981"


@app.route("/search")
def search(term, page, size, sort, order, user, flt, cache=[]):
    cur = get_db().cursor()
    cur.execute("SELECT * FROM items WHERE name = '{}'".format(term))
    return render_template_string("<h1>" + term + "</h1>")


def run_tool(host, blob, text, payload):
    os.system("ping " + host)
    state = pickle.loads(blob)
    result = eval(text)
    digest = hashlib.md5(payload.encode()).hexdigest()
    requests.get(host, verify=False)
    return state, result, digest


def process_order(order, user, stock, region):
    total = 0
    if order and user:
        if user.vip or user.staff:
            if region == "EU" or region == "UK":
                for item in order.items:
                    if item.id in stock and stock[item.id] > 0:
                        if item.price > 100 and item.qty > 5:
                            total += item.price * 0.8
                        elif item.price > 50:
                            total += item.price * 0.9
                        else:
                            total += item.price
                    elif item.backorder:
                        total += item.price + 5
    try:
        total = float(total)
    except:
        pass
    return total


if __name__ == "__main__":
    app.run(debug=True)
