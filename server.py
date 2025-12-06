from fastapi import FastAPI, APIRouter, HTTPException, Header, Request, Response, Depends
from fastapi.responses import JSONResponse, RedirectResponse
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timezone, timedelta
import httpx
import hashlib
import hmac
from passlib.context import CryptContext
from apscheduler.schedulers.asyncio import AsyncIOScheduler
import random
import json

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Scheduler for auto sync
scheduler = AsyncIOScheduler()

# Create the main app
app = FastAPI()
api_router = APIRouter(prefix="/api")

# Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# ==================== Models ====================

class UserCreate(BaseModel):
    email: EmailStr
    password: str
    name: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    email: str
    name: str
    picture: Optional[str] = None
    tenant_id: Optional[str] = None
    role: str = "user"
    created_at: datetime

class UserSession(BaseModel):
    model_config = ConfigDict(extra="ignore")
    user_id: str
    session_token: str
    expires_at: datetime
    created_at: datetime

class TenantCreate(BaseModel):
    name: str
    shopify_domain: Optional[str] = None
    shopify_api_key: Optional[str] = None
    shopify_api_secret: Optional[str] = None
    webhook_secret: Optional[str] = None

class TenantUpdate(BaseModel):
    name: Optional[str] = None
    shopify_domain: Optional[str] = None
    shopify_api_key: Optional[str] = None
    shopify_api_secret: Optional[str] = None
    webhook_secret: Optional[str] = None

class Tenant(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    name: str
    shopify_domain: Optional[str] = None
    shopify_api_key: Optional[str] = None
    shopify_api_secret: Optional[str] = None
    webhook_secret: Optional[str] = None
    created_at: datetime

class Customer(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    tenant_id: str
    shopify_customer_id: str
    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    total_spent: float = 0.0
    orders_count: int = 0
    created_at: datetime

class OrderLineItem(BaseModel):
    product_id: str
    product_name: str
    quantity: int
    price: float

class Order(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    tenant_id: str
    shopify_order_id: str
    customer_id: Optional[str] = None
    order_number: str
    total_price: float
    line_items: List[OrderLineItem] = []
    created_at: datetime

class Product(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    tenant_id: str
    shopify_product_id: str
    title: str
    price: float
    inventory: int
    created_at: datetime

class Event(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    tenant_id: str
    event_type: str
    customer_id: Optional[str] = None
    metadata: Dict[str, Any] = {}
    created_at: datetime

class SyncLog(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    tenant_id: str
    sync_type: str
    status: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    records_synced: int = 0
    error_message: Optional[str] = None

# ==================== Auth Helpers ====================

async def get_current_user(authorization: Optional[str] = Header(None), request: Request = None) -> Optional[User]:
    """Get current user from session token (cookie or header)"""
    session_token = None
    
    # Try cookie first
    if request:
        session_token = request.cookies.get("session_token")
    
    # Fallback to Authorization header
    if not session_token and authorization:
        session_token = authorization.replace("Bearer ", "")
    
    if not session_token:
        return None
    
    # Find session
    session = await db.user_sessions.find_one({
        "session_token": session_token,
        "expires_at": {"$gt": datetime.now(timezone.utc)}
    })
    
    if not session:
        return None
    
    # Find user
    user_doc = await db.users.find_one({"id": session["user_id"]})
    if not user_doc:
        return None
    
    user_doc.pop("_id", None)
    user_doc.pop("password_hash", None)
    return User(**user_doc)

async def require_auth(user: Optional[User] = Depends(get_current_user)) -> User:
    """Require authentication"""
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user

# ==================== Auth Routes ====================

@api_router.post("/auth/register")
async def register(user_data: UserCreate):
    """Register new user with email/password"""
    # Check if user exists
    existing = await db.users.find_one({"email": user_data.email})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Hash password
    password_hash = pwd_context.hash(user_data.password)
    
    # Create user
    user = {
        "id": str(uuid.uuid4()),
        "email": user_data.email,
        "name": user_data.name,
        "password_hash": password_hash,
        "picture": None,
        "tenant_id": None,
        "role": "user",
        "created_at": datetime.now(timezone.utc)
    }
    
    await db.users.insert_one(user.copy())
    
    # Create session
    session_token = str(uuid.uuid4())
    session = {
        "user_id": user["id"],
        "session_token": session_token,
        "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
        "created_at": datetime.now(timezone.utc)
    }
    await db.user_sessions.insert_one(session)
    
    # Return user with session
    user.pop("password_hash")
    user.pop("_id", None)
    
    # Convert datetime to ISO string for JSON serialization
    user["created_at"] = user["created_at"].isoformat()
    
    response = JSONResponse(content={
        "user": user,
        "session_token": session_token
    })
    
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        secure=True,
        samesite="none",
        max_age=7*24*60*60,
        path="/"
    )
    
    return response

@api_router.post("/auth/login")
async def login(credentials: UserLogin):
    """Login with email/password"""
    # Find user
    user = await db.users.find_one({"email": credentials.email})
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    # Verify password
    if not pwd_context.verify(credentials.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    # Create session
    session_token = str(uuid.uuid4())
    session = {
        "user_id": user["id"],
        "session_token": session_token,
        "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
        "created_at": datetime.now(timezone.utc)
    }
    await db.user_sessions.insert_one(session)
    
    # Return user
    user.pop("password_hash")
    user.pop("_id")
    
    # Convert datetime to ISO string for JSON serialization
    user["created_at"] = user["created_at"].isoformat() if isinstance(user.get("created_at"), datetime) else user.get("created_at")
    
    response = JSONResponse(content={
        "user": user,
        "session_token": session_token
    })
    
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        secure=True,
        samesite="none",
        max_age=7*24*60*60,
        path="/"
    )
    
    return response

@api_router.get("/auth/google")
async def google_auth():
    """Redirect to Google OAuth"""
    redirect_url = os.environ.get('REACT_APP_BACKEND_URL', '') + "/dashboard"
    auth_url = f"https://auth.emergentagent.com/?redirect={redirect_url}"
    return RedirectResponse(url=auth_url)

@api_router.post("/auth/session")
async def create_session_from_google(request: Request, x_session_id: str = Header(..., alias="X-Session-ID")):
    """Process Google OAuth session_id"""
    # Call Emergent Auth API
    async with httpx.AsyncClient() as client:
        response = await client.get(
            "https://demobackend.emergentagent.com/auth/v1/env/oauth/session-data",
            headers={"X-Session-ID": x_session_id}
        )
        
        if response.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid session")
        
        data = response.json()
    
    # Check if user exists
    user = await db.users.find_one({"email": data["email"]})
    
    if not user:
        # Create new user
        user = {
            "id": str(uuid.uuid4()),
            "email": data["email"],
            "name": data["name"],
            "picture": data.get("picture"),
            "tenant_id": None,
            "role": "user",
            "created_at": datetime.now(timezone.utc)
        }
        await db.users.insert_one(user.copy())
    
    # Create session with Emergent session_token
    session_token = data["session_token"]
    session = {
        "user_id": user["id"],
        "session_token": session_token,
        "expires_at": datetime.now(timezone.utc) + timedelta(days=7),
        "created_at": datetime.now(timezone.utc)
    }
    
    # Remove existing sessions for this user
    await db.user_sessions.delete_many({"user_id": user["id"]})
    await db.user_sessions.insert_one(session)
    
    # Return user
    user.pop("_id", None)
    
    # Convert datetime to ISO string for JSON serialization
    if isinstance(user.get("created_at"), datetime):
        user["created_at"] = user["created_at"].isoformat()
    
    response = JSONResponse(content={
        "user": user,
        "session_token": session_token
    })
    
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        secure=True,
        samesite="none",
        max_age=7*24*60*60,
        path="/"
    )
    
    return response

@api_router.get("/auth/me")
async def get_me(user: User = Depends(require_auth)):
    """Get current user"""
    return user

@api_router.post("/auth/logout")
async def logout(response: Response, user: User = Depends(require_auth)):
    """Logout user"""
    # Delete all sessions for user
    await db.user_sessions.delete_many({"user_id": user.id})
    
    # Clear cookie
    response.delete_cookie(key="session_token", path="/")
    
    return {"message": "Logged out successfully"}

# ==================== Tenant Routes ====================

@api_router.post("/tenants")
async def create_tenant(tenant_data: TenantCreate, user: User = Depends(require_auth)):
    """Create new tenant (onboarding)"""
    tenant = {
        "id": str(uuid.uuid4()),
        "name": tenant_data.name,
        "shopify_domain": tenant_data.shopify_domain,
        "shopify_api_key": tenant_data.shopify_api_key,
        "shopify_api_secret": tenant_data.shopify_api_secret,
        "webhook_secret": tenant_data.webhook_secret or str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc)
    }
    
    result = await db.tenants.insert_one(tenant.copy())
    
    # Assign tenant to user
    await db.users.update_one(
        {"id": user.id},
        {"$set": {"tenant_id": tenant["id"]}}
    )
    
    # Convert datetime for JSON
    tenant["created_at"] = tenant["created_at"].isoformat()
    return tenant

@api_router.get("/tenants/{tenant_id}")
async def get_tenant(tenant_id: str, user: User = Depends(require_auth)):
    """Get tenant details"""
    tenant = await db.tenants.find_one({"id": tenant_id})
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    tenant.pop("_id", None)
    if isinstance(tenant.get("created_at"), datetime):
        tenant["created_at"] = tenant["created_at"].isoformat()
    return tenant

@api_router.put("/tenants/{tenant_id}")
async def update_tenant(tenant_id: str, tenant_data: TenantUpdate, user: User = Depends(require_auth)):
    """Update tenant config"""
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    update_data = {k: v for k, v in tenant_data.model_dump().items() if v is not None}
    
    if update_data:
        await db.tenants.update_one(
            {"id": tenant_id},
            {"$set": update_data}
        )
    
    tenant = await db.tenants.find_one({"id": tenant_id})
    tenant.pop("_id", None)
    if isinstance(tenant.get("created_at"), datetime):
        tenant["created_at"] = tenant["created_at"].isoformat()
    return tenant

@api_router.get("/tenants")
async def list_tenants(user: User = Depends(require_auth)):
    """List user's tenants"""
    if user.tenant_id:
        tenants = await db.tenants.find({"id": user.tenant_id}).to_list(100)
    else:
        tenants = []
    
    for tenant in tenants:
        tenant.pop("_id", None)
        if isinstance(tenant.get("created_at"), datetime):
            tenant["created_at"] = tenant["created_at"].isoformat()
    
    return tenants

# ==================== Webhook Routes ====================

@api_router.post("/webhook/{tenant_id}/{webhook_type}")
async def receive_webhook(tenant_id: str, webhook_type: str, request: Request):
    """Receive Shopify webhooks"""
    # Get tenant
    tenant = await db.tenants.find_one({"id": tenant_id})
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")
    
    # Simple token validation
    auth_header = request.headers.get("Authorization", "")
    if tenant.get("webhook_secret") and tenant["webhook_secret"] not in auth_header:
        raise HTTPException(status_code=401, detail="Invalid webhook secret")
    
    # Parse webhook data
    data = await request.json()
    
    # Process based on type
    if webhook_type == "customers":
        await process_customer_webhook(tenant_id, data)
    elif webhook_type == "orders":
        await process_order_webhook(tenant_id, data)
    elif webhook_type == "products":
        await process_product_webhook(tenant_id, data)
    elif webhook_type == "events":
        await process_event_webhook(tenant_id, data)
    
    return {"status": "received"}

# ==================== Sync Routes ====================

@api_router.post("/sync/{tenant_id}")
async def trigger_sync(tenant_id: str, user: User = Depends(require_auth)):
    """Trigger manual sync"""
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Create sync log
    sync_log_id = str(uuid.uuid4())
    sync_log = {
        "id": sync_log_id,
        "tenant_id": tenant_id,
        "sync_type": "manual",
        "status": "in_progress",
        "started_at": datetime.now(timezone.utc),
        "records_synced": 0
    }
    await db.sync_logs.insert_one(sync_log.copy())
    
    # Perform sync
    try:
        records_synced = await perform_sync(tenant_id)
        
        await db.sync_logs.update_one(
            {"id": sync_log_id},
            {"$set": {
                "status": "completed",
                "completed_at": datetime.now(timezone.utc),
                "records_synced": records_synced
            }}
        )
        
        return {"status": "completed", "records_synced": records_synced}
    except Exception as e:
        await db.sync_logs.update_one(
            {"id": sync_log_id},
            {"$set": {
                "status": "failed",
                "completed_at": datetime.now(timezone.utc),
                "error_message": str(e)
            }}
        )
        raise HTTPException(status_code=500, detail=str(e))

# ==================== Metrics Routes ====================

@api_router.get("/metrics/{tenant_id}")
async def get_metrics(tenant_id: str, user: User = Depends(require_auth)):
    """Get dashboard metrics"""
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Total customers
    total_customers = await db.customers.count_documents({"tenant_id": tenant_id})
    
    # Total orders
    total_orders = await db.orders.count_documents({"tenant_id": tenant_id})
    
    # Total revenue
    revenue_pipeline = [
        {"$match": {"tenant_id": tenant_id}},
        {"$group": {"_id": None, "total": {"$sum": "$total_price"}}}
    ]
    revenue_result = await db.orders.aggregate(revenue_pipeline).to_list(1)
    total_revenue = revenue_result[0]["total"] if revenue_result else 0
    
    return {
        "total_customers": total_customers,
        "total_orders": total_orders,
        "total_revenue": round(total_revenue, 2)
    }

@api_router.get("/orders/{tenant_id}")
async def get_orders(
    tenant_id: str,
    start: Optional[str] = None,
    end: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
    user: User = Depends(require_auth)
):
    """Get orders with filters"""
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    query = {"tenant_id": tenant_id}
    
    # Date range filter
    if start or end:
        date_filter = {}
        if start:
            date_filter["$gte"] = datetime.fromisoformat(start.replace('Z', '+00:00'))
        if end:
            date_filter["$lte"] = datetime.fromisoformat(end.replace('Z', '+00:00'))
        query["created_at"] = date_filter
    
    # Get orders
    orders = await db.orders.find(query).sort("created_at", -1).skip(skip).limit(limit).to_list(limit)
    
    for order in orders:
        order.pop("_id")
    
    # Get total count
    total = await db.orders.count_documents(query)
    
    return {
        "orders": orders,
        "total": total,
        "skip": skip,
        "limit": limit
    }

@api_router.get("/customers/top/{tenant_id}")
async def get_top_customers(tenant_id: str, limit: int = 5, user: User = Depends(require_auth)):
    """Get top customers by spend"""
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    customers = await db.customers.find({"tenant_id": tenant_id}).sort("total_spent", -1).limit(limit).to_list(limit)
    
    for customer in customers:
        customer.pop("_id")
    
    return customers

@api_router.get("/orders/by-date/{tenant_id}")
async def get_orders_by_date(tenant_id: str, user: User = Depends(require_auth)):
    """Get orders grouped by date (last 30 days)"""
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Get orders from last 30 days
    start_date = datetime.now(timezone.utc) - timedelta(days=30)
    
    pipeline = [
        {"$match": {
            "tenant_id": tenant_id,
            "created_at": {"$gte": start_date}
        }},
        {"$group": {
            "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}},
            "count": {"$sum": 1},
            "total_revenue": {"$sum": "$total_price"}
        }},
        {"$sort": {"_id": 1}}
    ]
    
    results = await db.orders.aggregate(pipeline).to_list(100)
    
    return [
        {
            "date": r["_id"],
            "count": r["count"],
            "revenue": round(r["total_revenue"], 2)
        }
        for r in results
    ]

@api_router.get("/sync-logs/{tenant_id}")
async def get_sync_logs(tenant_id: str, user: User = Depends(require_auth)):
    """Get sync history"""
    # Check access
    if user.tenant_id != tenant_id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    
    logs = await db.sync_logs.find({"tenant_id": tenant_id}).sort("started_at", -1).limit(20).to_list(20)
    
    for log in logs:
        log.pop("_id")
    
    return logs

# ==================== Helper Functions ====================

async def process_customer_webhook(tenant_id: str, data: dict):
    """Process customer webhook"""
    customer = {
        "id": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "shopify_customer_id": data.get("id", str(random.randint(1000, 9999))),
        "email": data.get("email"),
        "first_name": data.get("first_name"),
        "last_name": data.get("last_name"),
        "total_spent": float(data.get("total_spent", 0)),
        "orders_count": data.get("orders_count", 0),
        "created_at": datetime.now(timezone.utc)
    }
    
    # Upsert customer
    await db.customers.update_one(
        {"tenant_id": tenant_id, "shopify_customer_id": customer["shopify_customer_id"]},
        {"$set": customer},
        upsert=True
    )

async def process_order_webhook(tenant_id: str, data: dict):
    """Process order webhook"""
    line_items = [
        {
            "product_id": str(item.get("product_id", "")),
            "product_name": item.get("name", ""),
            "quantity": item.get("quantity", 1),
            "price": float(item.get("price", 0))
        }
        for item in data.get("line_items", [])
    ]
    
    order = {
        "id": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "shopify_order_id": str(data.get("id", random.randint(1000, 9999))),
        "customer_id": data.get("customer", {}).get("id"),
        "order_number": data.get("order_number", str(random.randint(1000, 9999))),
        "total_price": float(data.get("total_price", 0)),
        "line_items": line_items,
        "created_at": datetime.now(timezone.utc)
    }
    
    await db.orders.insert_one(order)

async def process_product_webhook(tenant_id: str, data: dict):
    """Process product webhook"""
    product = {
        "id": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "shopify_product_id": str(data.get("id", random.randint(1000, 9999))),
        "title": data.get("title", ""),
        "price": float(data.get("variants", [{}])[0].get("price", 0)),
        "inventory": data.get("variants", [{}])[0].get("inventory_quantity", 0),
        "created_at": datetime.now(timezone.utc)
    }
    
    await db.products.update_one(
        {"tenant_id": tenant_id, "shopify_product_id": product["shopify_product_id"]},
        {"$set": product},
        upsert=True
    )

async def process_event_webhook(tenant_id: str, data: dict):
    """Process custom event webhook"""
    event = {
        "id": str(uuid.uuid4()),
        "tenant_id": tenant_id,
        "event_type": data.get("event_type", "custom"),
        "customer_id": data.get("customer_id"),
        "metadata": data.get("metadata", {}),
        "created_at": datetime.now(timezone.utc)
    }
    
    await db.events.insert_one(event)

async def perform_sync(tenant_id: str) -> int:
    """Perform data sync from Shopify (or mock data)"""
    tenant = await db.tenants.find_one({"id": tenant_id})
    if not tenant:
        raise ValueError("Tenant not found")
    
    records_synced = 0
    
    # Check if real API configured
    if tenant.get("shopify_domain") and tenant.get("shopify_api_key"):
        # TODO: Real Shopify API sync
        logger.info(f"Real API sync not implemented yet for tenant {tenant_id}")
        pass
    else:
        # Generate mock data
        records_synced = await generate_mock_data(tenant_id)
    
    return records_synced

async def generate_mock_data(tenant_id: str) -> int:
    """Generate mock Shopify data"""
    records = 0
    
    # Generate 10 customers
    for i in range(10):
        customer = {
            "id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "shopify_customer_id": str(random.randint(1000, 9999)),
            "email": f"customer{i}@example.com",
            "first_name": f"Customer",
            "last_name": f"#{i+1}",
            "total_spent": round(random.uniform(100, 5000), 2),
            "orders_count": random.randint(1, 20),
            "created_at": datetime.now(timezone.utc) - timedelta(days=random.randint(0, 90))
        }
        await db.customers.update_one(
            {"tenant_id": tenant_id, "shopify_customer_id": customer["shopify_customer_id"]},
            {"$set": customer},
            upsert=True
        )
        records += 1
    
    # Generate 30 orders
    for i in range(30):
        order = {
            "id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "shopify_order_id": str(random.randint(1000, 9999)),
            "customer_id": None,
            "order_number": f"#{1000 + i}",
            "total_price": round(random.uniform(50, 1000), 2),
            "line_items": [
                {
                    "product_id": str(uuid.uuid4()),
                    "product_name": f"Product {random.randint(1, 10)}",
                    "quantity": random.randint(1, 5),
                    "price": round(random.uniform(10, 200), 2)
                }
            ],
            "created_at": datetime.now(timezone.utc) - timedelta(days=random.randint(0, 30))
        }
        await db.orders.insert_one(order)
        records += 1
    
    # Generate 5 products
    for i in range(5):
        product = {
            "id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "shopify_product_id": str(random.randint(1000, 9999)),
            "title": f"Product {i+1}",
            "price": round(random.uniform(20, 500), 2),
            "inventory": random.randint(0, 100),
            "created_at": datetime.now(timezone.utc) - timedelta(days=random.randint(0, 60))
        }
        await db.products.update_one(
            {"tenant_id": tenant_id, "shopify_product_id": product["shopify_product_id"]},
            {"$set": product},
            upsert=True
        )
        records += 1
    
    return records

# ==================== Scheduled Sync ====================

async def scheduled_sync_job():
    """Run scheduled sync for all tenants"""
    logger.info("Running scheduled sync...")
    
    tenants = await db.tenants.find({}).to_list(1000)
    
    for tenant in tenants:
        try:
            sync_log_id = str(uuid.uuid4())
            sync_log = {
                "id": sync_log_id,
                "tenant_id": tenant["id"],
                "sync_type": "scheduled",
                "status": "in_progress",
                "started_at": datetime.now(timezone.utc),
                "records_synced": 0
            }
            await db.sync_logs.insert_one(sync_log.copy())
            
            records = await perform_sync(tenant["id"])
            
            await db.sync_logs.update_one(
                {"id": sync_log_id},
                {"$set": {
                    "status": "completed",
                    "completed_at": datetime.now(timezone.utc),
                    "records_synced": records
                }}
            )
            
            logger.info(f"Synced {records} records for tenant {tenant['id']}")
        except Exception as e:
            logger.error(f"Sync failed for tenant {tenant['id']}: {e}")
            await db.sync_logs.update_one(
                {"id": sync_log_id},
                {"$set": {
                    "status": "failed",
                    "completed_at": datetime.now(timezone.utc),
                    "error_message": str(e)
                }}
            )

# ==================== App Initialization ====================

@app.on_event("startup")
async def startup_event():
    """Start scheduler on app startup"""
    # Schedule sync every 6 hours
    scheduler.add_job(scheduled_sync_job, 'interval', hours=6, id='sync_job')
    scheduler.start()
    logger.info("Scheduler started")

@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    scheduler.shutdown()
    client.close()

# Include router
app.include_router(api_router)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)
