import os
import secrets
import time
from contextlib import contextmanager
from datetime import datetime

import psycopg2
from psycopg2.extras import RealDictCursor
import psutil
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pwdlib import PasswordHash

# Local learning configuration: no .env and no session secret.
DB = dict(host='localhost', port=5432, user='postgres', password='12345', dbname='incident_management')
app = FastAPI(title='Simple Incident Management')
app.mount('/static', StaticFiles(directory='static'), name='static')
templates = Jinja2Templates(directory='templates')
hasher = PasswordHash.recommended()
# Random login tokens held in memory. Restarting the server logs everyone out.
login_tokens = {}

@contextmanager
def database():
    conn = psycopg2.connect(**DB, cursor_factory=RealDictCursor)
    try:
        with conn:
            with conn.cursor() as cur:
                yield cur
    finally:
        conn.close()

def initialize():
    with database() as cur:
        cur.execute('''CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','engineer')))''')
        cur.execute('''CREATE TABLE IF NOT EXISTS applications (
            id SERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL, url TEXT NOT NULL DEFAULT '')''')
        cur.execute('''CREATE TABLE IF NOT EXISTS tickets (
            id SERIAL PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
            priority TEXT NOT NULL CHECK(priority IN ('P1','P2','P3')),
            status TEXT NOT NULL CHECK(status IN ('Open','Unresolved','Assigned','Resolved')),
            application_id INTEGER REFERENCES applications(id), assigned_to INTEGER REFERENCES users(id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())''')
        for name in ['Banking App','Payment App','HR Portal']:
            cur.execute('INSERT INTO applications(name) VALUES(%s) ON CONFLICT(name) DO NOTHING',(name,))
        cur.execute("SELECT id FROM users WHERE role='admin' LIMIT 1")
        if not cur.fetchone():
            # Change these through the login page after first startup if desired.
            cur.execute('INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,%s)',
                        ('Administrator','admin@example.com',hasher.hash('Admin@123456'),'admin'))

@app.on_event('startup')
def startup():
    initialize()

def current_user(request):
    token=request.cookies.get('login_token')
    uid=login_tokens.get(token)
    if not uid:return None
    with database() as cur:
        cur.execute('SELECT id,name,email,role FROM users WHERE id=%s',(uid,))
        return cur.fetchone()

def require(request):
    u=current_user(request)
    if not u:raise HTTPException(401,'Please log in')
    return u

def render(request, template, **values):
    return templates.TemplateResponse(request,template,{'user':current_user(request),**values})

@app.get('/')
def home(request:Request):
    return RedirectResponse('/dashboard' if current_user(request) else '/login')

@app.get('/login')
def login_page(request:Request):return render(request,'login.html')

@app.post('/login')
def login(request:Request,email:str=Form(...),password:str=Form(...)):
    with database() as cur:
        cur.execute('SELECT * FROM users WHERE email=%s',(email.strip().lower(),))
        u=cur.fetchone()
    if not u or not hasher.verify(password,u['password_hash']):
        return render(request,'login.html',error='Incorrect email or password')
    token=secrets.token_urlsafe(32)
    login_tokens[token]=u['id']
    response=RedirectResponse('/dashboard',status_code=303)
    response.set_cookie('login_token',token,httponly=True,samesite='lax',max_age=28800)
    return response

@app.get('/register')
def register_page(request:Request):return render(request,'register.html')

@app.post('/register')
def register(request:Request,name:str=Form(...),email:str=Form(...),password:str=Form(...)):
    if len(name.strip())<2 or '@' not in email or len(password)<8:
        return render(request,'register.html',error='Enter a name, valid email and password (8+ characters).')
    try:
        with database() as cur:
            cur.execute('INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,%s)',
                        (name.strip(),email.strip().lower(),hasher.hash(password),'engineer'))
    except psycopg2.errors.UniqueViolation:
        return render(request,'register.html',error='Email already registered')
    return RedirectResponse('/login',status_code=303)

@app.post('/logout')
def logout(request:Request):
    token=request.cookies.get('login_token')
    login_tokens.pop(token,None)
    response=RedirectResponse('/login',status_code=303)
    response.delete_cookie('login_token')
    return response

@app.get('/dashboard')
def dashboard(request:Request):
    if not current_user(request):return RedirectResponse('/login')
    return render(request,'dashboard.html')

@app.get('/api/summary')
def summary(request:Request):
    require(request)
    with database() as cur:
        cur.execute('SELECT status,COUNT(*) AS total FROM tickets GROUP BY status')
        statuses={x['status']:x['total'] for x in cur.fetchall()}
        cur.execute('SELECT priority,COUNT(*) AS total FROM tickets GROUP BY priority')
        priorities={x['priority']:x['total'] for x in cur.fetchall()}
        cur.execute('SELECT id,name,url FROM applications ORDER BY name')
        apps=cur.fetchall()
    return {'statuses':statuses,'priorities':priorities,'reported':sum(statuses.values()),
            'solved':statuses.get('Resolved',0),'assigned':statuses.get('Assigned',0),'applications':apps}

@app.get('/api/tickets')
def tickets(request:Request,status:str='Open',priority:str='All',page:int=1):
    require(request)
    if status not in ('All','Open','Unresolved','Assigned','Resolved') or priority not in ('All','P1','P2','P3'):
        raise HTTPException(400,'Invalid filter')
    page=max(1,page)
    where=" WHERE (%s='All' OR t.status=%s) AND (%s='All' OR t.priority=%s)"
    params=(status,status,priority,priority)
    with database() as cur:
        cur.execute('SELECT COUNT(*) AS total FROM tickets t'+where,params)
        total=cur.fetchone()['total']
        cur.execute('''SELECT t.id,t.title,t.description,t.priority,t.status,t.created_at,
            a.name AS application,u.name AS engineer FROM tickets t
            LEFT JOIN applications a ON a.id=t.application_id
            LEFT JOIN users u ON u.id=t.assigned_to'''+where+
            ' ORDER BY t.id DESC LIMIT 8 OFFSET %s',params+((page-1)*8,))
        items=cur.fetchall()
    return {'items':items,'total':total,'page':page}

@app.post('/api/tickets')
def create_ticket(request:Request,data:dict):
    require(request)
    title=str(data.get('title','')).strip()
    if not 3<=len(title)<=200 or data.get('priority') not in ('P1','P2','P3'):
        raise HTTPException(400,'Invalid title or priority')
    try: app_id=int(data.get('application_id'))
    except (ValueError,TypeError):raise HTTPException(400,'Select an application')
    with database() as cur:
        cur.execute('SELECT id FROM applications WHERE id=%s',(app_id,))
        if not cur.fetchone():raise HTTPException(400,'Unknown application')
        cur.execute('''INSERT INTO tickets(title,description,priority,status,application_id)
            VALUES(%s,%s,%s,'Open',%s) RETURNING id''',
            (title,str(data.get('description',''))[:1000],data['priority'],app_id))
        tid=cur.fetchone()['id']
    return {'id':tid}

@app.get('/api/engineers')
def engineers(request:Request):
    u=require(request)
    if u['role']!='admin':raise HTTPException(403,'Admin only')
    with database() as cur:
        cur.execute("SELECT id,name,email FROM users WHERE role='engineer' ORDER BY name")
        return cur.fetchall()

@app.patch('/api/tickets/{ticket_id}')
def update_ticket(ticket_id:int,request:Request,data:dict):
    u=require(request)
    status=data.get('status')
    if status not in ('Open','Unresolved','Assigned','Resolved'):raise HTTPException(400,'Invalid status')
    with database() as cur:
        cur.execute('SELECT assigned_to FROM tickets WHERE id=%s',(ticket_id,))
        row=cur.fetchone()
        if not row:raise HTTPException(404,'Ticket not found')
        if u['role']=='admin':
            engineer_id=data.get('engineer_id')
            if engineer_id is not None:
                try: engineer_id=int(engineer_id)
                except (TypeError,ValueError):raise HTTPException(400,'Invalid engineer')
                cur.execute("SELECT id FROM users WHERE id=%s AND role='engineer'",(engineer_id,))
                if not cur.fetchone():raise HTTPException(400,'Engineer not found')
            cur.execute('UPDATE tickets SET status=%s,assigned_to=COALESCE(%s,assigned_to) WHERE id=%s',
                        (status,engineer_id,ticket_id))
        else:
            if row['assigned_to']!=u['id']:
                raise HTTPException(403,'Only your assigned tickets can be updated')
            cur.execute('UPDATE tickets SET status=%s WHERE id=%s',(status,ticket_id))
    return {'message':'Ticket updated'}

@app.get('/api/monitor')
def monitor(request:Request,application_id:int):
    require(request)
    with database() as cur:
        cur.execute('SELECT id,name,url FROM applications WHERE id=%s',(application_id,))
        app_row=cur.fetchone()
        if not app_row:raise HTTPException(404,'Application not found')
    # These are real LOCAL MACHINE metrics, not per-application telemetry.
    return {'cpu':psutil.cpu_percent(interval=0.1),'memory':psutil.virtual_memory().percent,
            'response_ms':None,'note':'CPU and memory are for the FastAPI host. Application response-time monitoring is not configured.'}

FAQ={'ticket':'Click New Ticket to create an incident.','p1':'P1 is critical priority.',
     'p2':'P2 is high priority.','p3':'P3 is medium priority.',
     'monitor':'Select an application and click App Monitor. CPU and memory show local server usage.',
     'assign':'Admins can assign tickets to registered engineers.',
     'login':'Use your registered email and password to sign in.'}
@app.post('/api/chat')
def chat(request:Request,data:dict):
    require(request)
    question=str(data.get('message','')).lower()[:300]
    for keyword,answer in FAQ.items():
        if keyword in question:return {'answer':answer}
    return {'answer':'Ask about tickets, P1/P2/P3, monitoring, assignment or login.'}

@app.get('/api/health')
def health():return {'status':'ok'}
