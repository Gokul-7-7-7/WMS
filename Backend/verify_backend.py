import sys
import os
from datetime import datetime

# Add the Backend path directly as absolute path
sys.path.append("/Users/gokulraj/Desktop/WMS/Backend")

try:
    from main import Base, DBUser, DBProduct, DBOrder, DBNotification, DBSession, hash_password, verify_password, SessionLocal, engine
    print("SUCCESS: Modules and models imported successfully.")
except Exception as e:
    print(f"FAILED to import main or dependencies: {e}")
    sys.exit(1)

def test_security():
    print("\n--- Testing Hashing Security ---")
    pwd = "mysecretpassword123"
    hashed = hash_password(pwd)
    print(f"Password: {pwd}")
    print(f"Hashed result: {hashed}")
    
    # Verify correct
    if verify_password(pwd, hashed):
        print("SUCCESS: Password verification matches.")
    else:
        print("FAILED: Password verification failed.")
        sys.exit(1)
        
    # Verify wrong password
    if not verify_password("wrongpassword", hashed):
        print("SUCCESS: Invalid password rejected.")
    else:
        print("FAILED: Invalid password accepted.")
        sys.exit(1)

def test_database():
    print("\n--- Testing Database Schema and Seeding ---")
    
    # Make sure startup events are run to trigger seeding
    db = SessionLocal()
    try:
        # Check users seeded
        user_count = db.query(DBUser).count()
        print(f"Total seeded users: {user_count}")
        if user_count == 0:
            print("Seeding database manually for test context...")
            from main import seed_database
            seed_database(db)
            user_count = db.query(DBUser).count()
            print(f"Total users after seeding: {user_count}")
            
        if user_count == 0:
            print("FAILED: Users not seeded.")
            sys.exit(1)
            
        director = db.query(DBUser).filter(DBUser.username == "director").first()
        if director:
            print(f"SUCCESS: Found administrative user: {director.name} (Role: {director.role})")
            # Verify its seeded password
            if verify_password("password123", director.password_hash):
                print("SUCCESS: Hashed password for 'director' is verified.")
            else:
                print("FAILED: Password verification for director failed.")
                sys.exit(1)
        else:
            print("FAILED: Administrative user 'director' not found.")
            sys.exit(1)
            
        # Check products seeded
        prod_count = db.query(DBProduct).count()
        print(f"Total seeded products: {prod_count}")
        if prod_count < 7:
            print(f"FAILED: Only found {prod_count} products (expected at least 7).")
            sys.exit(1)
        else:
            print("SUCCESS: Products successfully seeded.")
            
        # Check orders seeded
        order_count = db.query(DBOrder).count()
        print(f"Total seeded orders: {order_count}")
        if order_count < 6:
            print(f"FAILED: Only found {order_count} orders (expected at least 6).")
            sys.exit(1)
        else:
            print("SUCCESS: Orders successfully seeded.")
            
        # Check notifications seeded
        notif_count = db.query(DBNotification).count()
        print(f"Total seeded notifications: {notif_count}")
        if notif_count < 4:
            print(f"FAILED: Only found {notif_count} notifications (expected at least 4).")
            sys.exit(1)
        else:
            print("SUCCESS: Notifications successfully seeded.")
            
    except Exception as e:
        print(f"FAILED during database query: {e}")
        sys.exit(1)
    finally:
        db.close()

if __name__ == "__main__":
    test_security()
    test_database()
    print("\nALL LOCAL INTEGRATION TESTS PASSED SUCCESSFULLY!")
