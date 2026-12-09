import hashlib
import os
import secrets
from datetime import datetime, timedelta
from typing import List, Optional
from fastapi import FastAPI, Depends, HTTPException, Header, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean
from sqlalchemy.orm import sessionmaker, Session, declarative_base
from pydantic import BaseModel

# Database Setup
SQLALCHEMY_DATABASE_URL = "sqlite:///./vulture_wms.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- SECURITY UTILITIES ---
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt.hex() + ":" + key.hex()

def verify_password(password: str, hashed: str) -> bool:
    try:
        salt_hex, key_hex = hashed.split(":")
        salt = bytes.fromhex(salt_hex)
        key = bytes.fromhex(key_hex)
        new_key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
        return new_key == key
    except Exception:
        return False

# --- DATABASE MODELS ---
class DBUser(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, index=True)
    name = Column(String)
    email = Column(String, unique=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    role = Column(String)  # 'Operator', 'Warehouse Admin', 'Auditor', 'admin'
    phone = Column(String, nullable=True)
    active = Column(Boolean, default=True)

class DBSession(Base):
    __tablename__ = "sessions"
    token = Column(String, primary_key=True, index=True)
    user_id = Column(String, index=True)
    expires_at = Column(String)  # ISO datetime string

class DBProduct(Base):
    __tablename__ = "products"
    id = Column(String, primary_key=True, index=True)
    name = Column(String)
    sku = Column(String, unique=True, index=True)
    category = Column(String)
    stock = Column(Integer)
    price = Column(Float)
    location = Column(String)
    minStock = Column(Integer)
    status = Column(String)

class DBOrder(Base):
    __tablename__ = "orders"
    id = Column(String, primary_key=True, index=True)
    customer = Column(String)
    date = Column(String)
    itemsCount = Column(Integer)
    status = Column(String)  # 'Pending', 'Processing', 'Dispatched', 'Delivered'
    tracking = Column(String)
    priority = Column(String)  # 'Low', 'Medium', 'High', 'Critical'

class DBNotification(Base):
    __tablename__ = "notifications"
    id = Column(Integer, primary_key=True, autoincrement=True)
    type = Column(String)  # 'warning', 'critical', 'success', 'info'
    message = Column(String)
    time = Column(String)  # Formatted datetime string

# Create tables
Base.metadata.create_all(bind=engine)

# --- PYDANTIC SCHEMAS ---
class ProductSchema(BaseModel):
    id: str
    name: str
    sku: str
    category: str
    stock: int
    price: float
    location: str
    minStock: int
    status: str
    class Config:
        from_attributes = True

class OrderSchema(BaseModel):
    id: str
    customer: str
    date: str
    itemsCount: int
    status: str
    tracking: str
    priority: str
    class Config:
        from_attributes = True

class UserSchema(BaseModel):
    id: str
    name: str
    email: str
    username: str
    role: str
    phone: Optional[str] = None
    active: bool
    class Config:
        from_attributes = True

class UserCreateSchema(BaseModel):
    name: str
    email: str
    username: str
    role: str
    phone: Optional[str] = None
    password: str

class NotificationSchema(BaseModel):
    id: int
    type: str
    message: str
    time: str
    class Config:
        from_attributes = True

class NotificationCreateSchema(BaseModel):
    type: str
    message: str
    time: str

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    name: str
    username: str
    email: str
    phone: Optional[str] = None
    password: str

# --- APP SETUP ---
app = FastAPI(title="VULTURE WMS API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1",
        "http://localhost",
        "null",  # Allows file:// opened HTML files
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# DB Dependency
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Token Auth Dependency
def get_current_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> DBUser:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header",
        )
    token = authorization.split(" ")[1]
    db_session = db.query(DBSession).filter(DBSession.token == token).first()
    if not db_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session not found or expired",
        )
    
    try:
        expiry = datetime.fromisoformat(db_session.expires_at)
        if datetime.utcnow() > expiry:
            db.delete(db_session)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired",
            )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session expiry format",
        )

    user = db.query(DBUser).filter(DBUser.id == db_session.user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    if not user.active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is deactivated",
        )
    return user

# --- SEEDING LOGIC ---
def seed_database(db: Session):
    if db.query(DBUser).count() > 0:
        return

    # Seed Default Users (sjenkins, dmiller, rzheng, mbrody, director)
    default_users = [
        {"id": "USR-01", "name": "Sarah Jenkins", "email": "s.jenkins@vulture.com", "username": "sjenkins", "role": "Operator", "phone": "+1 (555) 902-1244", "active": True},
        {"id": "USR-02", "name": "David Miller", "email": "d.miller@vulture.com", "username": "dmiller", "role": "Warehouse Admin", "phone": "+1 (555) 301-4455", "active": True},
        {"id": "USR-03", "name": "Rachel Zheng", "email": "r.zheng@vulture.com", "username": "rzheng", "role": "Auditor", "phone": "+1 (555) 781-9922", "active": True},
        {"id": "USR-04", "name": "Marcus Brody", "email": "m.brody@vulture.com", "username": "mbrody", "role": "Operator", "phone": "+1 (555) 433-2891", "active": False},
        {"id": "USR-ADMIN", "name": "Global Logistics Director", "email": "director@vulture.com", "username": "director", "role": "admin", "phone": "+1 (555) 100-1000", "active": True}
    ]
    hashed_pwd = hash_password("password123")
    for u_data in default_users:
        db.add(DBUser(
            id=u_data["id"],
            name=u_data["name"],
            email=u_data["email"],
            username=u_data["username"],
            role=u_data["role"],
            phone=u_data["phone"],
            active=u_data["active"],
            password_hash=hashed_pwd
        ))

    # Seed Products
    default_products = [
        {"id": "PROD-1024", "name": "iPhone 15 Pro Max", "sku": "MB-IP15PM-256", "category": "Mobiles", "stock": 1420, "price": 1199.99, "location": "Aisle 4, Bay B2", "minStock": 300, "status": "In Stock"},
        {"id": "PROD-1025", "name": "MacBook Pro 16\" M3 Max", "sku": "LP-MBP16-M3M", "category": "Laptops", "stock": 85, "price": 3499.00, "location": "Zone C, Platform 1", "minStock": 10, "status": "In Stock"},
        {"id": "PROD-1026", "name": "iPad Air 5th Gen", "sku": "TB-IPAA5-64", "category": "Tablets", "stock": 12, "price": 599.00, "location": "Aisle 1, Bin F4", "minStock": 20, "status": "Low Stock"},
        {"id": "PROD-1027", "name": "Sony WH-1000XM5", "sku": "HP-SNY-XM5", "category": "Headphones", "stock": 0, "price": 398.00, "location": "Aisle 2, Bin A9", "minStock": 15, "status": "Out of Stock"},
        {"id": "PROD-1028", "name": "Apple Watch Series 9", "sku": "SW-AW9-45", "category": "SmartWatches", "stock": 450, "price": 399.00, "location": "Aisle 9, Bay A1", "minStock": 50, "status": "In Stock"},
        {"id": "PROD-1029", "name": "Anker 100W USB-C Charger", "sku": "AC-ANK-100W", "category": "Accessories", "stock": 18, "price": 45.00, "location": "Aisle 5, Bin D7", "minStock": 25, "status": "Low Stock"},
        {"id": "PROD-1030", "name": "Samsung Galaxy S24 Ultra", "sku": "MB-SGS24U-512", "category": "Mobiles", "stock": 1100, "price": 1299.99, "location": "Aisle 1, Bin D2", "minStock": 100, "status": "In Stock"}
    ]
    for p_data in default_products:
        db.add(DBProduct(**p_data))

    # Seed Orders
    default_orders = [
        {"id": "ORD-99810", "customer": "Nexus Logistics Global", "date": "2026-06-21", "itemsCount": 45, "status": "Dispatched", "tracking": "TRK-NX-88210", "priority": "High"},
        {"id": "ORD-99809", "customer": "Vanguard Aerospace Inc", "date": "2026-06-20", "itemsCount": 12, "status": "Processing", "tracking": "TRK-VA-77192", "priority": "Critical"},
        {"id": "ORD-99808", "customer": "Apex Heavy Hardware Co", "date": "2026-06-19", "itemsCount": 3, "status": "Delivered", "tracking": "TRK-AH-33019", "priority": "Medium"},
        {"id": "ORD-99807", "customer": "Stellar Tech Distributors", "date": "2026-06-19", "itemsCount": 88, "status": "Dispatched", "tracking": "TRK-ST-99102", "priority": "High"},
        {"id": "ORD-99806", "customer": "EcoFreight Solutions", "date": "2026-06-18", "itemsCount": 154, "status": "Pending", "tracking": "TBD", "priority": "Low"},
        {"id": "ORD-99805", "customer": "Nova Grid Electrics", "date": "2026-06-17", "itemsCount": 22, "status": "Delivered", "tracking": "TRK-NG-44510", "priority": "Medium"}
    ]
    for o_data in default_orders:
        db.add(DBOrder(**o_data))

    # Seed Notifications
    now = datetime.now()
    default_notifications = [
        {"type": "warning", "message": "Low Stock Alert: Precision Calibrated Laser Scanner (12 units remaining).", "time": (now - timedelta(minutes=5)).strftime("%m/%d/%Y, %I:%M:%S %p")},
        {"type": "critical", "message": "Item Out of Stock: Biometric QR Access Controller Node (PROD-1027).", "time": (now - timedelta(minutes=20)).strftime("%m/%d/%Y, %I:%M:%S %p")},
        {"type": "success", "message": "Inbound shipment #SH-4592 successfully checked-in to Zone C.", "time": (now - timedelta(hours=1)).strftime("%m/%d/%Y, %I:%M:%S %p")},
        {"type": "info", "message": "System wide backup complete. 4,510 records saved.", "time": (now - timedelta(hours=4)).strftime("%m/%d/%Y, %I:%M:%S %p")}
    ]
    for n_data in default_notifications:
        db.add(DBNotification(**n_data))

    db.commit()

@app.on_event("startup")
def startup_populate():
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()

# --- API ROUTES: AUTHENTICATION ---
@app.post("/api/auth/register")
def auth_register(req: RegisterRequest, db: Session = Depends(get_db)):
    # Check if username or email exists
    if db.query(DBUser).filter(DBUser.username == req.username).first():
        raise HTTPException(status_code=400, detail="Username is already registered")
    if db.query(DBUser).filter(DBUser.email == req.email).first():
        raise HTTPException(status_code=400, detail="Email is already registered")

    user_id = f"USR-{secrets.randbelow(90) + 10}"
    # Generate unique user_id if exists
    while db.query(DBUser).filter(DBUser.id == user_id).first():
        user_id = f"USR-{secrets.randbelow(90) + 10}"

    db_user = DBUser(
        id=user_id,
        name=req.name,
        email=req.email,
        username=req.username,
        password_hash=hash_password(req.password),
        role="Operator",
        phone=req.phone,
        active=True
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)

    # Generate session token
    token = secrets.token_hex(32)
    expiry = datetime.utcnow() + timedelta(days=7)
    db_session = DBSession(
        token=token,
        user_id=db_user.id,
        expires_at=expiry.isoformat()
    )
    db.add(db_session)
    db.commit()

    return {
        "access_token": token,
        "user": {
            "id": db_user.id,
            "name": db_user.name,
            "email": db_user.email,
            "username": db_user.username,
            "role": db_user.role,
            "phone": db_user.phone,
            "active": db_user.active
        }
    }

@app.post("/api/auth/login")
def auth_login(req: LoginRequest, db: Session = Depends(get_db)):
    # Find user by username or email
    db_user = db.query(DBUser).filter(
        (DBUser.username == req.username) | (DBUser.email == req.username)
    ).first()
    
    if not db_user or not verify_password(req.password, db_user.password_hash):
        raise HTTPException(status_code=400, detail="Invalid username or password")
        
    if not db_user.active:
        raise HTTPException(status_code=400, detail="User account is inactive. Please contact administrator.")

    # Check and reuse active session or create new one
    token = secrets.token_hex(32)
    expiry = datetime.utcnow() + timedelta(days=7)
    db_session = DBSession(
        token=token,
        user_id=db_user.id,
        expires_at=expiry.isoformat()
    )
    db.add(db_session)
    db.commit()

    return {
        "access_token": token,
        "user": {
            "id": db_user.id,
            "name": db_user.name,
            "email": db_user.email,
            "username": db_user.username,
            "role": db_user.role,
            "phone": db_user.phone,
            "active": db_user.active
        }
    }

@app.post("/api/auth/logout")
def auth_logout(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
        db_session = db.query(DBSession).filter(DBSession.token == token).first()
        if db_session:
            db.delete(db_session)
            db.commit()
    return {"status": "success", "message": "Logged out successfully"}

@app.get("/api/auth/me")
def auth_me(current_user: DBUser = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "name": current_user.name,
        "email": current_user.email,
        "username": current_user.username,
        "role": current_user.role,
        "phone": current_user.phone,
        "active": current_user.active
    }

# --- API ROUTES: PRODUCTS ---
@app.get("/api/products", response_model=List[ProductSchema])
def get_products(db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    return db.query(DBProduct).all()

@app.post("/api/products", response_model=ProductSchema)
def add_product(product: ProductSchema, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    # Check if exists
    db_p = db.query(DBProduct).filter(DBProduct.id == product.id).first()
    if db_p:
        raise HTTPException(status_code=400, detail="Product ID already exists")
    db_p = db.query(DBProduct).filter(DBProduct.sku == product.sku).first()
    if db_p:
        raise HTTPException(status_code=400, detail="SKU already exists")
        
    db_p = DBProduct(**product.dict())
    db.add(db_p)
    db.commit()
    db.refresh(db_p)
    return db_p

@app.put("/api/products/{id}", response_model=ProductSchema)
def update_product(id: str, product_data: ProductSchema, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_p = db.query(DBProduct).filter(DBProduct.id == id).first()
    if not db_p:
        raise HTTPException(status_code=404, detail="Product not found")
        
    # Check SKU unique constraint if SKU changed
    if db_p.sku != product_data.sku:
        if db.query(DBProduct).filter(DBProduct.sku == product_data.sku).first():
            raise HTTPException(status_code=400, detail="SKU already exists in another product")
            
    db_p.name = product_data.name
    db_p.sku = product_data.sku
    db_p.category = product_data.category
    db_p.stock = product_data.stock
    db_p.price = product_data.price
    db_p.location = product_data.location
    db_p.minStock = product_data.minStock
    db_p.status = product_data.status
    
    db.commit()
    db.refresh(db_p)
    return db_p

@app.delete("/api/products/{id}")
def delete_product(id: str, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_p = db.query(DBProduct).filter(DBProduct.id == id).first()
    if not db_p:
        raise HTTPException(status_code=404, detail="Product not found")
    db.delete(db_p)
    db.commit()
    return {"status": "success", "message": f"Product {id} has been deleted"}

# --- API ROUTES: ORDERS ---
@app.get("/api/orders", response_model=List[OrderSchema])
def get_orders(db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    return db.query(DBOrder).all()

@app.post("/api/orders", response_model=OrderSchema)
def add_order(order: OrderSchema, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_o = db.query(DBOrder).filter(DBOrder.id == order.id).first()
    if db_o:
        raise HTTPException(status_code=400, detail="Order ID already exists")
    db_o = DBOrder(**order.dict())
    db.add(db_o)
    db.commit()
    db.refresh(db_o)
    return db_o

@app.put("/api/orders/{id}", response_model=OrderSchema)
def update_order(id: str, order_data: OrderSchema, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_o = db.query(DBOrder).filter(DBOrder.id == id).first()
    if not db_o:
        raise HTTPException(status_code=404, detail="Order not found")
        
    db_o.customer = order_data.customer
    db_o.date = order_data.date
    db_o.itemsCount = order_data.itemsCount
    db_o.status = order_data.status
    db_o.tracking = order_data.tracking
    db_o.priority = order_data.priority
    
    db.commit()
    db.refresh(db_o)
    return db_o

@app.delete("/api/orders/{id}")
def delete_order(id: str, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_o = db.query(DBOrder).filter(DBOrder.id == id).first()
    if not db_o:
        raise HTTPException(status_code=404, detail="Order not found")
    db.delete(db_o)
    db.commit()
    return {"status": "success", "message": f"Order {id} has been deleted"}

# --- API ROUTES: USERS ---
@app.get("/api/users", response_model=List[UserSchema])
def get_users(db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    # Allow operators to view users but admins get full access.
    return db.query(DBUser).all()

@app.post("/api/users", response_model=UserSchema)
def add_user(user_data: UserCreateSchema, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    # Check duplicate email/username
    if db.query(DBUser).filter(DBUser.username == user_data.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(DBUser).filter(DBUser.email == user_data.email).first():
        raise HTTPException(status_code=400, detail="Email already exists")
        
    user_id = f"USR-{secrets.randbelow(90) + 10}"
    while db.query(DBUser).filter(DBUser.id == user_id).first():
        user_id = f"USR-{secrets.randbelow(90) + 10}"
        
    db_user = DBUser(
        id=user_id,
        name=user_data.name,
        email=user_data.email,
        username=user_data.username,
        role=user_data.role,
        phone=user_data.phone,
        active=True,
        password_hash=hash_password(user_data.password)
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

@app.put("/api/users/{id}", response_model=UserSchema)
def update_user(id: str, user_data: UserSchema, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_user = db.query(DBUser).filter(DBUser.id == id).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
        
    # Check duplicate
    if db_user.username != user_data.username:
        if db.query(DBUser).filter(DBUser.username == user_data.username).first():
            raise HTTPException(status_code=400, detail="Username already exists")
    if db_user.email != user_data.email:
        if db.query(DBUser).filter(DBUser.email == user_data.email).first():
            raise HTTPException(status_code=400, detail="Email already exists")
            
    db_user.name = user_data.name
    db_user.email = user_data.email
    db_user.username = user_data.username
    db_user.role = user_data.role
    db_user.phone = user_data.phone
    db_user.active = user_data.active
    
    db.commit()
    db.refresh(db_user)
    return db_user

@app.put("/api/users/{id}/toggle-status", response_model=UserSchema)
def toggle_user_status(id: str, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_user = db.query(DBUser).filter(DBUser.id == id).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
        
    db_user.active = not db_user.active
    db.commit()
    db.refresh(db_user)
    return db_user

@app.delete("/api/users/{id}")
def delete_user(id: str, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_user = db.query(DBUser).filter(DBUser.id == id).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(db_user)
    db.commit()
    return {"status": "success", "message": f"User {id} has been deleted"}

# --- API ROUTES: NOTIFICATIONS ---
@app.get("/api/notifications", response_model=List[NotificationSchema])
def get_notifications(db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    return db.query(DBNotification).all()

@app.post("/api/notifications", response_model=NotificationSchema)
def add_notification(notification: NotificationCreateSchema, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_n = DBNotification(
        type=notification.type,
        message=notification.message,
        time=notification.time
    )
    db.add(db_n)
    db.commit()
    db.refresh(db_n)
    return db_n

@app.delete("/api/notifications/{id}")
def delete_notification(id: int, db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db_n = db.query(DBNotification).filter(DBNotification.id == id).first()
    if not db_n:
        raise HTTPException(status_code=404, detail="Notification not found")
    db.delete(db_n)
    db.commit()
    return {"status": "success", "message": f"Notification {id} has been deleted"}

@app.delete("/api/notifications")
def clear_all_notifications(db: Session = Depends(get_db), current_user: DBUser = Depends(get_current_user)):
    db.query(DBNotification).delete()
    db.commit()
    return {"status": "success", "message": "All notifications cleared"}

# --- HEALTH CHECK & STATIC FILES / FRONTEND SERVING ---
@app.api_route("/health", methods=["GET", "HEAD"])
def health_check():
    return {"status": "ok"}

@app.api_route("/", methods=["GET", "HEAD"])
def read_root():
    frontend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "Frontend"))
    index_path = os.path.join(frontend_dir, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    raise HTTPException(status_code=404, detail="index.html not found in Frontend directory")