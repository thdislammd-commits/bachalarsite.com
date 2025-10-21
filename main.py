from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import json
from typing import List, Optional
from passlib.context import CryptContext
from datetime import timedelta
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt

# --- Security & Configuration ---
SECRET_KEY = "a_very_secret_key_change_this_in_production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

app = FastAPI()

# --- CORS Configuration ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Pydantic Models ---
class Listing(BaseModel):
    id: int
    title: str
    price: float
    location: str
    posted_by: str
    image: Optional[str] = None
    description: Optional[str] = None
    bedrooms: Optional[int] = None
    bathrooms: Optional[int] = None
    phone: Optional[str] = None
    email: Optional[str] = None

class CreateListing(BaseModel):
    title: str
    price: float
    location: str
    image: Optional[str] = None
    description: Optional[str] = None
    bedrooms: Optional[int] = None
    bathrooms: Optional[int] = None
    phone: Optional[str] = None
    email: Optional[str] = None

class User(BaseModel):
    email: str

class UserInDB(User):
    hashed_password: str

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    email: Optional[str] = None

class UserCreate(BaseModel):
    email: str
    password: str

# --- Helper Functions for Data Handling ---
LISTINGS_FILE = 'listings.json'
USERS_FILE = 'users.json'

def read_json_db(file_path: str) -> List[dict]:
    try:
        with open(file_path, 'r') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []

def write_json_db(file_path: str, data: List[dict]):
    with open(file_path, 'w') as f:
        json.dump(data, f, indent=4)

# --- Password & Token Utilities ---
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

# --- User Authentication ---
def get_user(email: str):
    users = read_json_db(USERS_FILE)
    for user in users:
        if user["email"] == email:
            return UserInDB(**user)
    return None

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=401,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise credentials_exception
        token_data = TokenData(email=email)
    except JWTError:
        raise credentials_exception
    user = get_user(email=token_data.email)
    if user is None:
        raise credentials_exception
    return user

# --- API Endpoints ---
@app.post("/token", response_model=Token)
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    user = get_user(form_data.username)
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.email}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/register", response_model=User, status_code=201)
def register_user(user_data: UserCreate):
    users = read_json_db(USERS_FILE)
    if any(u['email'] == user_data.email for u in users):
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_password = get_password_hash(user_data.password)
    new_user = {"email": user_data.email, "hashed_password": hashed_password}
    users.append(new_user)
    write_json_db(USERS_FILE, users)
    return User(email=user_data.email)

@app.get("/users/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

@app.get("/")
def read_root():
    return {"message": "Welcome to the bachalarsite.com backend!"}

@app.get("/listings", response_model=List[Listing])
def get_listings(q: Optional[str] = None):
    listings = read_json_db(LISTINGS_FILE)
    if q:
        search_term = q.lower()
        return [l for l in listings if search_term in l.get("location", "").lower()]
    return listings

@app.get("/listings/{listing_id}", response_model=Listing)
def get_listing(listing_id: int):
    listings = read_json_db(LISTINGS_FILE)
    for listing in listings:
        if listing["id"] == listing_id:
            return listing
    raise HTTPException(status_code=404, detail="Listing not found")

@app.post("/listings", response_model=Listing, status_code=201)
def create_listing(listing_data: CreateListing, current_user: User = Depends(get_current_user)):
    listings = read_json_db(LISTINGS_FILE)
    new_id = max([l['id'] for l in listings]) + 1 if listings else 1
    
    new_listing = listing_data.dict()
    new_listing['id'] = new_id
    new_listing['posted_by'] = current_user.email # Associate with logged-in user
    
    listings.append(new_listing)
    write_json_db(LISTINGS_FILE, listings)
    
    return new_listing
