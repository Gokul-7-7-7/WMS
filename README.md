# VULTURE — Enterprise Warehouse Management System

Full-stack Warehouse Management System (WMS) built with **FastAPI**, **SQLAlchemy**, **SQLite**, and a responsive **Tailwind CSS** web frontend.

## Live Demo

- **Live Application:** https://wms-00e1.onrender.com
- **API Documentation (Swagger UI):** https://wms-00e1.onrender.com/docs

> **Note:** Hosted on Render's free tier, so the first visit after inactivity may take ~30–50 seconds while the server wakes up.

## Features

- **Authentication & Sessions:** Register, login, logout, and bearer-token session validation (`/api/auth/*`)
- **Inventory & Products:** Create, list, update, and delete products with SKU, stock, price, and warehouse location (`/api/products`)
- **Order Management:** Track orders, item counts, priority, status, and tracking IDs (`/api/orders`)
- **User Management:** Manage operators, warehouse admins, auditors, and account status (`/api/users`)
- **Notifications:** Create, list, and clear system alerts (`/api/notifications`)

## Tech Stack

- **Backend:** Python, FastAPI, Uvicorn, SQLAlchemy, Pydantic, SQLite
- **Frontend:** HTML5, Tailwind CSS, Chart.js, Font Awesome, Vanilla JavaScript

## Run Locally

```bash
pip install -r requirements.txt
uvicorn Backend.main:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000` in your browser.
