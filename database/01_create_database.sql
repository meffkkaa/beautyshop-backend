SELECT 'CREATE DATABASE beautyshop ENCODING ''UTF8'''
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'beautyshop')\gexec
