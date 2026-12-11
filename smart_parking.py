import csv, hashlib, hmac, io, json, os, secrets, threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import streamlit as st

st.set_page_config(page_title="Campus Parking", layout="wide")

st.markdown("""<style>
.stApp { background:#F4F5F7; color:#14213D; }
.stApp p, .stApp label, .stApp h1, .stApp h2, .stApp h3, .stApp summary { color:#14213D; }
.stApp input, .stApp div[data-baseweb] > div { background:#FFF; color:#14213D; }
.stApp button { background:#FFF; border:1px solid #14213D; border-radius:4px; }
.stApp button[role=tab] { border:0; background:transparent; }
.block-container { max-width:1000px; }
.mast { background:#14213D; padding:26px 28px; border-bottom:5px solid #E9B949;
        font:400 32px Georgia,serif; color:#FFF; }
.mast small { display:block; font:14px system-ui,sans-serif; color:#C9D1E3; margin-top:6px; }
.lot { background:#2B2F36; padding:16px; border-radius:6px; display:grid; gap:10px 0;
       grid-template-columns:repeat(auto-fill,minmax(58px,1fr)); }
.bay { height:52px; line-height:52px; text-align:center; color:#E8E8E8;
       border-left:2px solid #8D929B; border-right:2px solid #8D929B; }
.bay.full { background:#E9B949; color:#14213D; font-weight:700; }
.bay.visitor { border-top:3px solid #E9B949; }
</style>""", unsafe_allow_html=True)

FILE = "parking_v2.json"
IST = timezone(timedelta(hours=5, minutes=30))
REGULAR, VISITOR = range(1, 36), range(36, 41)   # 35 regular + 5 visitor slots
ADMIN_PASSWORD = os.getenv("PARKING_ADMIN", "admin123")

# Code 39 barcode patterns (1 = black bar, 0 = white gap). No extra library needed.
EDGE = "100010111011101"
PATTERNS = {"0": "101000111011101", "1": "111010001010111", "2": "101110001010111", "3": "111011100010101", "4": "101000111010111", "5": "111010001110101", "6": "101110001110101", "7": "101000101110111", "8": "111010001011101", "9": "101110001011101", "A": "111010100010111", "B": "101110100010111", "C": "111011101000101", "D": "101011100010111", "E": "111010111000101", "F": "101110111000101", "G": "101010001110111", "H": "111010100011101", "I": "101110100011101", "J": "101011100011101", "K": "111010101000111", "L": "101110101000111", "M": "111011101010001", "N": "101011101000111", "O": "111010111010001", "P": "101110111010001", "Q": "101010111000111", "R": "111010101110001", "S": "101110101110001", "T": "101011101110001", "U": "111000101010111", "V": "100011101010111", "W": "111000111010101", "X": "100010111010111", "Y": "111000101110101", "Z": "100011101110101"}


# ---------- data ----------
def now():
    return datetime.now(IST)


def fmt(iso):
    return datetime.fromisoformat(iso).strftime("%d %b, %I:%M %p")


def hashed(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 100_000).hex()


def account(role, name, vehicle, password):
    salt = secrets.token_hex(16)
    return {"role": role, "name": name, "vehicle": vehicle.upper(),
            "salt": salt, "pw": hashed(password, salt)}


def check(user, password):
    return bool(user) and hmac.compare_digest(user["pw"], hashed(password, user["salt"]))


def fresh():
    users = {f"DS{i:03d}": account("Student", f"Student {i}", "", "park123") for i in range(1, 11)}
    users.update({f"FC{i:03d}": account("Faculty", f"Faculty {i}", "", "park123") for i in range(1, 6)})
    return {"users": users, "inside": {}, "released": {}, "log": [], "visitors": 0}


def log(d, code, action, slot="", note=""):
    u = d["users"].get(code, {})
    d["log"].insert(0, {"Date": now().strftime("%d-%m-%Y"), "Time": now().strftime("%H:%M:%S"),
                        "ID": code, "Name": u.get("name", ""), "Vehicle": u.get("vehicle", ""),
                        "Action": action, "Slot": str(slot), "Note": note})


@st.cache_resource
def get_lock():
    return threading.RLock()


@contextmanager
def db():
    """Load, free slots whose declared leaving time has passed, then save."""
    with get_lock():
        if os.path.exists(FILE):
            with open(FILE) as f:
                d = json.load(f)
        else:
            d = fresh()
        for code, rec in list(d["inside"].items()):
            if rec.get("leave_at") and now() >= datetime.fromisoformat(rec["leave_at"]):
                d["released"][code] = d["inside"].pop(code)["slot"]
                log(d, code, "Slot released", d["released"][code], "Declared leaving time reached")
        yield d
        with open(FILE + ".tmp", "w") as f:
            json.dump(d, f)
        os.replace(FILE + ".tmp", FILE)


def read():
    with db() as d:
        return d


def overdue(u):
    return u["role"] == "Visitor" and now() > datetime.fromisoformat(u["until"])


def scan(d, code):
    """First scan is entry, second scan is exit."""
    u = d["users"].get(code)
    if not u:
        return False, "This barcode is not registered."
    visitor = u["role"] == "Visitor"
    if code in d["released"]:
        slot = d["released"].pop(code)
        log(d, code, "Exit", slot, "After early-leave update")
        return True, f"Exit recorded for {u['name']}."
    if code in d["inside"]:
        if overdue(u) and u.get("request", {}).get("status") != "Approved":
            log(d, code, "Exit blocked", d["inside"][code]["slot"], "Time limit crossed")
            return False, "Time limit crossed. Send an exit request from your login and wait for approval."
        slot = d["inside"].pop(code)["slot"]
        log(d, code, "Exit", slot)
        if visitor:
            u["used"] = True
        return True, f"Goodbye {u['name']}. Slot {slot} is free."
    if visitor and (u.get("used") or overdue(u)):
        return False, "This visitor pass has expired."
    taken = {r["slot"] for r in d["inside"].values()}
    slot = next((s for s in (VISITOR if visitor else REGULAR) if s not in taken), None)
    if slot is None:
        return False, "Parking is full for your category."
    d["inside"][code] = {"slot": slot, "in": now().isoformat()}
    log(d, code, "Entry", slot)
    return True, f"Welcome {u['name']}. Park in slot {slot}."


# ---------- helpers ----------
def done(ok, message):
    st.session_state.flash = (ok, message)
    st.rerun()


def barcode_svg(code):
    bits = "0".join([EDGE] + [PATTERNS[c] for c in code] + [EDGE])
    bars = "".join(f'<rect x="{20 + i * 2}" y="10" width="2" height="80"/>'
                   for i, b in enumerate(bits) if b == "1")
    w = len(bits) * 2 + 40
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="120">'
            f'<rect width="100%" height="100%" fill="white"/>{bars}'
            f'<text x="{w // 2}" y="110" text-anchor="middle" font-size="16">{code}</text></svg>')


def show_barcode(code):
    svg = barcode_svg(code)
    st.image(svg)
    st.download_button("Download barcode", svg, f"{code}.svg", "image/svg+xml")


def today_at(t):
    return datetime.combine(now().date(), t, IST)


@st.fragment(run_every=30)
def board():
    with db() as d:
        used = {r["slot"] for r in d["inside"].values()}
    a, b, c = st.columns(3)
    a.metric("Total slots", 40)
    b.metric("Occupied", len(used))
    c.metric("Free", 40 - len(used))
    st.markdown('<div class="lot">' + "".join(
        f'<div class="bay {"full" if s in used else ""} {"visitor" if s in VISITOR else ""}">{s}</div>'
        for s in range(1, 41)) + "</div>", unsafe_allow_html=True)
    st.caption("Yellow bay: occupied. Yellow top line: visitor bay.")


# ---------- screens ----------
def login(role):
    with st.form(f"login_{role}"):
        label = {"Student": "Student ID", "Faculty": "Faculty ID", "Visitor": "Pass ID",
                 "Security": "Username (SECURITY)"}[role]
        code = st.text_input(label).strip().upper()
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Log in"):
            if role == "Security":
                ok = code == "SECURITY" and hmac.compare_digest(password.encode(), ADMIN_PASSWORD.encode())
            else:
                with db() as d:
                    u = d["users"].get(code)
                ok = check(u, password) and u["role"] == role
            if ok:
                st.session_state.user = (code, role)
                st.rerun()
            st.error("Wrong ID or password.")


def new_visitor():
    st.subheader("New visitor")
    with st.form("new_visitor"):
        name = st.text_input("Name").strip()
        vehicle = st.text_input("Vehicle number").strip()
        purpose = st.text_input("Purpose of visit").strip()
        until = st.time_input("I will leave by (today)", value=None, step=300)
        password = st.text_input("Create a password (4 or more characters)", type="password")
        if st.form_submit_button("Get visitor pass"):
            if not (name and vehicle and purpose and until and len(password) >= 4):
                st.error("Fill every field. The password needs at least 4 characters.")
            elif today_at(until) <= now():
                st.error("Choose a leaving time later than now.")
            else:
                with db() as d:
                    d["visitors"] += 1
                    code = f"V{d['visitors']:03d}"
                    d["users"][code] = account("Visitor", name, vehicle, password)
                    d["users"][code].update(purpose=purpose, until=today_at(until).isoformat())
                    log(d, code, "Pass issued", note=purpose)
                st.session_state.user = (code, "Visitor")
                done(True, f"Your pass ID is {code}. Note it down and show the barcode at the gate.")


def member(code):
    d = read()
    u = d["users"].get(code)
    if not u:
        del st.session_state.user
        st.rerun()
    rec = d["inside"].get(code)
    st.subheader(u["name"])
    if rec:
        st.write(f"Parked in **slot {rec['slot']}** since {fmt(rec['in'])}.")
    elif code in d["released"]:
        st.warning("Your slot has been released for others. Please leave and scan at the gate.")
    else:
        st.write("Not parked. Show your barcode at the gate to get a slot.")
    show_barcode(code)

    if u["role"] == "Visitor":
        st.write(f"Vehicle {u['vehicle']}. Leave by **{fmt(u['until'])}**.")
        req = u.get("request")
        if req:
            st.info(f"Exit request: {req['status']}")
        if rec and (not req or req["status"] == "Rejected"):
            if overdue(u):
                st.error("Your time limit has passed. You need approval to exit.")
            with st.form("request", clear_on_submit=True):
                reason = st.text_area("Reason for the exit request").strip()
                if st.form_submit_button("Send exit request"):
                    if not reason:
                        st.error("Write a reason.")
                    else:
                        with db() as d:
                            d["users"][code]["request"] = {"reason": reason, "status": "Pending"}
                            log(d, code, "Exit requested", note=reason)
                        done(True, "Request sent to security.")
    elif rec:
        st.subheader("Leaving early?")
        if rec.get("leave_at"):
            st.info(f"Your slot will be released at {fmt(rec['leave_at'])}.")
        with st.form("early"):
            t = st.time_input("I will leave at (today)", value=None, step=300)
            save_btn, cancel_btn = st.columns(2)
            save_it = save_btn.form_submit_button("Save leaving time")
            cancel = cancel_btn.form_submit_button("Cancel leaving time")
        if save_it or cancel:
            if save_it and (not t or today_at(t) <= now()):
                st.error("Choose a time later than now.")
            else:
                with db() as d:
                    live = d["inside"].get(code)
                    if live:
                        if cancel:
                            live.pop("leave_at", None)
                        else:
                            live["leave_at"] = today_at(t).isoformat()
                        log(d, code, "Leaving time cancelled" if cancel else "Leaving time set", live["slot"])
                done(bool(live), "Leaving time updated." if live else "You are no longer parked.")

    with st.expander("Edit vehicle number or password"):
        with st.form("profile", clear_on_submit=True):
            vehicle = st.text_input("New vehicle number").strip().upper()
            old = st.text_input("Current password", type="password")
            new = st.text_input("New password (optional)", type="password")
            if st.form_submit_button("Save changes"):
                if not check(u, old):
                    st.error("Current password is wrong.")
                elif new and len(new) < 4:
                    st.error("Use at least 4 characters.")
                else:
                    with db() as d:
                        me = d["users"][code]
                        me.update(account(me["role"], me["name"], vehicle or me["vehicle"], new or old))
                    done(True, "Changes saved.")

    with st.expander("My history"):
        st.dataframe([r for r in d["log"] if r["ID"] == code], hide_index=True)


def security():
    gate, requests, people, history = st.tabs(["Gate scan", "Exit requests", "People", "Records"])
    d = read()
    with gate:
        with st.form("gate", clear_on_submit=True):
            code = st.text_input("Scan a barcode, or type the ID and press Enter").strip().upper()
            if st.form_submit_button("Scan"):
                with db() as d:
                    result = scan(d, code)
                done(*result)
        rows = [{"ID": c, "Name": d["users"][c]["name"], "Vehicle": d["users"][c]["vehicle"],
                 "Slot": r["slot"], "Entered": fmt(r["in"]),
                 "Overstaying": "Yes" if overdue(d["users"][c]) else ""} for c, r in d["inside"].items()]
        st.write("Vehicles inside now")
        st.dataframe(rows, hide_index=True)

    with requests:
        pending = {c: u for c, u in d["users"].items()
                   if u.get("request", {}).get("status") == "Pending" and c in d["inside"]}
        if not pending:
            st.write("No requests waiting.")
        for c, u in pending.items():
            st.write(f"{c}, {u['name']}, vehicle {u['vehicle']}, due {fmt(u['until'])}")
            st.text(u["request"]["reason"])
            yes, no = st.columns(2)
            for col, label, status in ((yes, "Approve", "Approved"), (no, "Reject", "Rejected")):
                if col.button(label, key=f"{status}_{c}"):
                    with db() as d:
                        d["users"][c]["request"]["status"] = status
                        log(d, c, f"Request {status.lower()}")
                    done(True, f"Request {status.lower()}.")

    with people:
        with st.form("register", clear_on_submit=True):
            role = st.radio("Type", ["Student", "Faculty"], horizontal=True)
            code = st.text_input("College ID or USN").strip().upper()
            name = st.text_input("Full name").strip()
            vehicle = st.text_input("Vehicle number").strip()
            password = st.text_input("Starting password", type="password")
            if st.form_submit_button("Register"):
                valid = code.isascii() and code.isalnum() and len(code) <= 12 and code != "SECURITY"
                if not (valid and name and vehicle and len(password) >= 4):
                    st.error("Fill every field. ID: up to 12 letters or numbers. Password: 4 or more.")
                elif code in d["users"]:
                    st.error("This ID already exists.")
                else:
                    with db() as d:
                        d["users"][code] = account(role, name, vehicle, password)
                    done(True, f"{code} registered.")
        chosen = st.selectbox("Barcode or removal for", sorted(d["users"]))
        if chosen:
            show_barcode(chosen)
            if st.button("Remove this person"):
                if chosen in d["inside"] or chosen in d["released"]:
                    st.error("Record their exit first.")
                else:
                    with db() as d:
                        d["users"].pop(chosen, None)
                    done(True, f"{chosen} removed.")

    with history:
        if d["log"]:
            st.dataframe(d["log"], hide_index=True)
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=d["log"][0])
            writer.writeheader()
            for row in d["log"]:   # stop spreadsheet formulas typed into text fields
                writer.writerow({k: "'" + v if v.startswith(("=", "+", "-", "@")) else v
                                 for k, v in row.items()})
            st.download_button("Download records (CSV)", out.getvalue(), "parking_records.csv", "text/csv")
        else:
            st.write("No records yet. Entries appear after the first scan.")


# ---------- page ----------
st.markdown('<div class="mast">Campus Smart Parking<small>Two-wheeler entry, exit and slot allotment</small></div>',
            unsafe_allow_html=True)
flash = st.session_state.pop("flash", None)
if flash:
    (st.success if flash[0] else st.error)(flash[1])
board()

if "user" in st.session_state:
    code, role = st.session_state.user
    st.divider()
    if st.button("Log out"):
        del st.session_state.user
        st.rerun()
    security() if role == "Security" else member(code)
else:
    for tab, role in zip(st.tabs(["Student", "Faculty", "Visitor", "Security"]),
                         ["Student", "Faculty", "Visitor", "Security"]):
        with tab:
            login(role)
            if role == "Visitor":
                new_visitor()

with st.expander("Why this system"):
    st.write("About 25 two-wheelers were parked in two irregular rows. Some were parked behind "
             "others, making it difficult for students to take their bikes out.")