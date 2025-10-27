from aiohttp import web
import asyncpg
from dotenv import load_dotenv
import os
from passlib.hash import pbkdf2_sha256
import base64
import logging

load_dotenv()

DATABASE_CONFIG = {
    "user": os.getenv("POSTGRES_USER"),
    "password": os.getenv("POSTGRES_PASSWORD"),
    "database": os.getenv("POSTGRES_DB"),
    "host": os.getenv("POSTGRES_HOST", "localhost"),
    "port": int(os.getenv("POSTGRES_PORT", 5432)),
}

routes = web.RouteTableDef()

async def init_db(pool):
    async with pool.acquire() as conn:
        await conn.execute('''
            CREATE TABLE IF NOT EXISTS "user" (
                id SERIAL PRIMARY KEY,
                email VARCHAR(128) UNIQUE NOT NULL,
                password_hash VARCHAR(256) NOT NULL
            );
        ''')
        await conn.execute('''
            CREATE TABLE IF NOT EXISTS advertisement (
                id SERIAL PRIMARY KEY,
                title VARCHAR(255) NOT NULL,
                description TEXT,
                created_at TIMESTAMP DEFAULT now(),
                owner_id INTEGER NOT NULL REFERENCES "user"(id)
            );
        ''')

async def verify_auth(request):
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Basic '):
        return None
    try:
        encoded = auth_header.split(' ', 1)[1]
        decoded = base64.b64decode(encoded).decode()
        email, password = decoded.split(':', 1)
    except Exception:
        return None
    async with request.app['db'].acquire() as conn:
        user = await conn.fetchrow('SELECT * FROM "user" WHERE email=$1', email)
        if user and pbkdf2_sha256.verify(password, user['password_hash']):
            return user
    return None

@routes.post('/register')
async def register(request):
    data = await request.json()
    email = data.get('email')
    password = data.get('password')
    if not email or not password:
        return web.json_response({"error": "Email and password required"}, status=400)
    async with request.app['db'].acquire() as conn:
        exists = await conn.fetchrow('SELECT * FROM "user" WHERE email=$1', email)
        if exists:
            return web.json_response({"error": "User already exists"}, status=400)
        password_hash = pbkdf2_sha256.hash(password)
        await conn.execute('INSERT INTO "user"(email, password_hash) VALUES($1, $2)', email, password_hash)
    return web.json_response({"message": "User registered"}, status=201)

@routes.post('/ads')
async def create_ad(request):
    user = await verify_auth(request)
    if not user:
        return web.json_response({'error': 'Unauthorized'}, status=401)
    data = await request.json()
    title = data.get('title')
    if not title:
        return web.json_response({"error": "Title required"}, status=400)
    description = data.get('description', '')
    async with request.app['db'].acquire() as conn:
        ad_id = await conn.fetchval(
            'INSERT INTO advertisement (title, description, owner_id) VALUES ($1, $2, $3) RETURNING id',
            title, description, user['id']
        )
        ad = await conn.fetchrow('SELECT * FROM advertisement WHERE id=$1', ad_id)
    return web.json_response({
        'id': ad['id'],
        'title': ad['title'],
        'description': ad['description'],
        'created_at': ad['created_at'].isoformat(),
        'owner_id': ad['owner_id'],
    }, status=201)

@routes.get('/ads/{ad_id}')
async def get_ad(request):
    try:
        ad_id = int(request.match_info['ad_id'])
    except ValueError:
        return web.json_response({"error": "Invalid ad ID"}, status=400)
    async with request.app['db'].acquire() as conn:
        ad = await conn.fetchrow('SELECT * FROM advertisement WHERE id=$1', ad_id)
        if not ad:
            raise web.HTTPNotFound(text="Advertisement not found")
    return web.json_response({
        'id': ad['id'],
        'title': ad['title'],
        'description': ad['description'],
        'created_at': ad['created_at'].isoformat(),
        'owner_id': ad['owner_id']
    })

@routes.put('/ads/{ad_id}')
async def update_ad(request):
    user = await verify_auth(request)
    if not user:
        return web.json_response({'error': 'Unauthorized'}, status=401)
    try:
        ad_id = int(request.match_info['ad_id'])
    except ValueError:
        return web.json_response({"error": "Invalid ad ID"}, status=400)
    data = await request.json()
    async with request.app['db'].acquire() as conn:
        ad = await conn.fetchrow('SELECT * FROM advertisement WHERE id=$1', ad_id)
        if not ad:
            raise web.HTTPNotFound(text="Advertisement not found")
        if ad['owner_id'] != user['id']:
            return web.json_response({'error': 'Forbidden'}, status=403)
        title = data.get('title', ad['title'])
        description = data.get('description', ad['description'])
        await conn.execute('UPDATE advertisement SET title=$1, description=$2 WHERE id=$3', title, description, ad_id)
        updated_ad = await conn.fetchrow('SELECT * FROM advertisement WHERE id=$1', ad_id)
    return web.json_response({
        'id': updated_ad['id'],
        'title': updated_ad['title'],
        'description': updated_ad['description'],
        'created_at': updated_ad['created_at'].isoformat(),
        'owner_id': updated_ad['owner_id']
    })

@routes.delete('/ads/{ad_id}')
async def delete_ad(request):
    user = await verify_auth(request)
    if not user:
        return web.json_response({'error': 'Unauthorized'}, status=401)
    try:
        ad_id = int(request.match_info['ad_id'])
    except ValueError:
        return web.json_response({"error": "Invalid ad ID"}, status=400)
    async with request.app['db'].acquire() as conn:
        ad = await conn.fetchrow('SELECT * FROM advertisement WHERE id=$1', ad_id)
        if not ad:
            raise web.HTTPNotFound(text="Advertisement not found")
        if ad['owner_id'] != user['id']:
            return web.json_response({'error': 'Forbidden'}, status=403)
        await conn.execute('DELETE FROM advertisement WHERE id=$1', ad_id)
    return web.Response(status=204)

app = web.Application()
app.add_routes(routes)

async def init_app():
    app['db'] = await asyncpg.create_pool(**DATABASE_CONFIG)
    await init_db(app['db'])
    return app

if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    web.run_app(init_app(), host='0.0.0.0', port=5001)
