# NailVesta Quick App Navigator - Cloud Version

Cloud ERP-style navigation hub for NailVesta Streamlit tools.

## Render settings

Build Command:

```bash
pip install -r requirements.txt
```

Start Command:

```bash
gunicorn app:app
```

## Environment variables

Set these in Render:

- `DATABASE_URL`
- `SECRET_KEY`
- `ADMIN_EMAIL`
- `ADMIN_PASSWORD`

## Notes

- Supabase tables should already exist: `tools`, `users`, `usage_logs`.
- The first admin user is created automatically from `ADMIN_EMAIL` and `ADMIN_PASSWORD`.
- Admin can add/update tools and authorized users after login.
