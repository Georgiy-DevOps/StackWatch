// Общие параметры E2E. Ключ — тестовый, живёт только во временном каталоге стенда.
export const PORT = Number(process.env.E2E_PORT ?? 4391);
export const ORIGIN = `http://127.0.0.1:${PORT}`;
export const ACCESS_KEY = 'e2e-access-key-not-a-secret-0001';
