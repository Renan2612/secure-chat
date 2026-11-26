-- Apaga do banco FINAL tudo o que os ataques criaram (usuários atk-/snf-
-- @example.invalid, suas salas, chaves, mensagens e sessões). Usado pelo
-- attack-matrix.sh (no trap de saída) e pelo painel de ataques (Encerrar).
WITH u AS (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid'),
     r AS (SELECT id AS room FROM rooms WHERE created_by IN (SELECT id FROM u) OR owner_id IN (SELECT id FROM u)
           UNION SELECT room FROM rooms_users WHERE user_id IN (SELECT id FROM u))
DELETE FROM rooms WHERE id IN (SELECT room FROM r);
DELETE FROM room_key_wraps WHERE recipient_id IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid') OR sender_id IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid');
DELETE FROM room_key_versions WHERE created_by IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid');
DELETE FROM messages WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid');
DELETE FROM rooms_users WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid');
DELETE FROM room_bans WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid');
DELETE FROM user_keys WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid');
DELETE FROM user_sessions WHERE (sess->>'userId')::int IN (SELECT id FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid');
DELETE FROM users WHERE email LIKE 'atk-%@example.invalid' OR email LIKE 'snf-%@example.invalid';
