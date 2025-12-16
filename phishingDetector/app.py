from fastapi import FastAPI, Depends, File, UploadFile, Response, Cookie, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import torch
import torch.nn as nn
from sentence_transformers import SentenceTransformer
import re
import hashlib

from sqlalchemy.orm import Session
from database import SessionLocal, engine
import models

from email.parser import BytesParser
from email import policy
from bs4 import BeautifulSoup
from datetime import datetime

# Database
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

models.Base.metadata.create_all(bind=engine)

# Fastapi setup
app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory="frontend"), name="static")

@app.get("/")
def home():
    return FileResponse("frontend/index.html")

# Password hashing
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed

# Auth models
class UserCreate(BaseModel):
    username: str
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

# User management endpoints
@app.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):
    existing = db.query(models.User).filter(models.User.username == user.username).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username already taken")

    new_user = models.User(
        username=user.username,
        password_hash=hash_password(user.password)
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {"message": "User registered successfully"}

@app.post("/login")
def login(user: UserLogin, response: Response, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.username == user.username).first()
    if not db_user or not verify_password(user.password, db_user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    response.set_cookie(
        key="session_user",
        value=str(db_user.id),
        httponly=True,
        max_age=7*24*3600
    )
    return {"message": "Login successful"}

@app.post("/logout")
def logout(response: Response):
    response.delete_cookie("session_user")
    return {"message": "Logged out"}


def get_current_user(
    session_user: str | None = Cookie(default=None),
    db: Session = Depends(get_db)
):
    if session_user is None:
        return None
    return db.query(models.User).get(int(session_user))


# Email request model
class EmailRequest(BaseModel):
    email_text: str


# Neural network
class PhishingNN(nn.Module):
    def __init__(self, input_dim):
        super().__init__()
        self.model = nn.Sequential(
            nn.Linear(input_dim, 128),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(64, 1)
        )
    def forward(self, x):
        return self.model(x)

device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
model = PhishingNN(input_dim=384).to(device)
model.load_state_dict(torch.load("model.pt", map_location=device))
model.eval()

embed_model = SentenceTransformer('all-MiniLM-L6-v2')


def clean_text(text):
    text = str(text).lower()
    text = re.sub(r'https?://\S+|www\.\S+',
                  lambda m: f"<URL> {re.sub(r'^https?://', '', m.group()).split('/')[0]}",
                  text)
    text = re.sub(r'\S+@\S+', lambda m: f"<EMAIL> {m.group().split('@')[1]}", text)
    text = re.sub(r'[^a-z0-9@./-<>\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text)
    return text.strip()

def detect(email_text: str):
    text = clean_text(email_text)
    if len(text) < 50:
        return {"label": "UNKNOWN", "probability": 0.0, "warning": f"Email too short ({len(text)} chars)"}

    emb = embed_model.encode([text], convert_to_tensor=True).to(device)
    with torch.no_grad():
        logits = model(emb)
        prob = torch.sigmoid(logits).item()
    
    label = "PHISHING" if prob > 0.5 else "SAFE"
    return {"label": label, "probability": prob}


@app.post("/detect")
def detect_api(
    request: EmailRequest,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):
    result = detect(request.email_text)

    history_item = models.History(
        user_id=current_user.id if current_user else None,
        email_text=request.email_text,
        label=result["label"],
        probability=result["probability"]
    )
    db.add(history_item)
    db.commit()
    db.refresh(history_item)

    return result

@app.get("/history")
def get_history(
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):
    q = db.query(models.History).order_by(models.History.id.desc())

    if current_user:
        q = q.filter(models.History.user_id == current_user.id)
    else:
        q = q.filter(models.History.user_id.is_(None))

    rows = q.all()

    return [
        {
            "id": r.id,
            "email_text": r.email_text,
            "label": r.label,
            "probability": r.probability,
            "created_at": r.created_at.isoformat(),
            "user_id": r.user_id
        } for r in rows
    ]


# Parse .eml
@app.post("/parse-eml")
async def parse_eml(eml_file: UploadFile = File(...)):
    content = await eml_file.read()
    msg = BytesParser(policy=policy.default).parsebytes(content)

    body_part = msg.get_body(preferencelist=('plain',))
    body = body_part.get_content() if body_part else None

    if not body:
        html_part = msg.get_body(preferencelist=('html',))
        if html_part:
            body = BeautifulSoup(html_part.get_content(), "html.parser").get_text()

    if not body:
        body = ""

    lines = [line.strip() for line in body.splitlines()]
    body = "\n".join(line for line in lines if line)

    return {"body": body, "attachments": []}
