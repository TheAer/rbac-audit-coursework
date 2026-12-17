-- ============================================================================
-- 02_audit_triggers.sql: Тригери аудиту та збережені функції RBAC (PostgreSQL)
-- ============================================================================

-- 1. Тригерна функція для автоматичного логування змін у таблиці user_roles
CREATE OR REPLACE FUNCTION fn_audit_user_roles()
RETURNS TRIGGER AS $$
DECLARE
    v_actor_id   INT;
    v_client_ip  INET;
    v_session_id VARCHAR(100);
    v_event_type VARCHAR(40);
BEGIN
    -- Зчитуємо контекст сесії (хто і з якого IP виконує операцію)
    v_actor_id   := NULLIF(current_setting('app.actor_user_id', true), '')::INT;
    v_client_ip  := COALESCE(NULLIF(current_setting('app.client_ip', true), ''), '127.0.0.1')::INET;
    v_session_id := NULLIF(current_setting('app.session_id', true), '');

    IF (TG_OP = 'INSERT') THEN
        v_actor_id   := COALESCE(v_actor_id, NEW.assigned_by);
        v_event_type := 'ROLE_ASSIGN';

        INSERT INTO audit_logs (
            event_type, actor_user_id, session_id, target_user_id, target_role_id,
            ip_address, status, old_values, new_values
        ) VALUES (
            v_event_type, v_actor_id, v_session_id, NEW.user_id, NEW.role_id,
            v_client_ip, 'SUCCESS', NULL, to_jsonb(NEW)
        );
        RETURN NEW;

    ELSIF (TG_OP = 'UPDATE') THEN
        -- Якщо роль перевели з активної у відкликану (is_active: true -> false)
        IF (OLD.is_active = TRUE AND NEW.is_active = FALSE) THEN
            v_actor_id   := COALESCE(v_actor_id, NEW.revoked_by);
            v_event_type := 'ROLE_REVOKE';
        ELSE
            v_actor_id   := COALESCE(v_actor_id, NEW.assigned_by);
            v_event_type := 'ROLE_ASSIGN';
        END IF;

        INSERT INTO audit_logs (
            event_type, actor_user_id, session_id, target_user_id, target_role_id,
            ip_address, status, old_values, new_values
        ) VALUES (
            v_event_type, v_actor_id, v_session_id, NEW.user_id, NEW.role_id,
            v_client_ip, 'SUCCESS', to_jsonb(OLD), to_jsonb(NEW)
        );
        RETURN NEW;

    ELSIF (TG_OP = 'DELETE') THEN
        INSERT INTO audit_logs (
            event_type, actor_user_id, session_id, target_user_id, target_role_id,
            ip_address, status, old_values, new_values
        ) VALUES (
            'ROLE_REVOKE', v_actor_id, v_session_id, OLD.user_id, OLD.role_id,
            v_client_ip, 'SUCCESS', to_jsonb(OLD), NULL
        );
        RETURN OLD;
    END IF;

    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_user_roles ON user_roles;
CREATE TRIGGER trg_audit_user_roles
AFTER INSERT OR UPDATE OR DELETE ON user_roles
FOR EACH ROW EXECUTE FUNCTION fn_audit_user_roles();


-- 2. Тригерна функція для логування змін прав у ролей (role_permissions)
CREATE OR REPLACE FUNCTION fn_audit_role_permissions()
RETURNS TRIGGER AS $$
DECLARE
    v_actor_id    INT;
    v_client_ip   INET;
    v_session_id  VARCHAR(100);
    v_perm_id     INT;
    v_resource_id INT;
    v_action      VARCHAR(30);
BEGIN
    v_actor_id   := NULLIF(current_setting('app.actor_user_id', true), '')::INT;
    v_client_ip  := COALESCE(NULLIF(current_setting('app.client_ip', true), ''), '127.0.0.1')::INET;
    v_session_id := NULLIF(current_setting('app.session_id', true), '');

    v_perm_id := COALESCE(NEW.permission_id, OLD.permission_id);

    -- Підтягуємо ресурс і дію, до яких належить змінений дозвіл
    SELECT resource_id, action
      INTO v_resource_id, v_action
      FROM permissions
     WHERE permission_id = v_perm_id;

    IF (TG_OP = 'INSERT') THEN
        v_actor_id := COALESCE(v_actor_id, NEW.granted_by);
        INSERT INTO audit_logs (
            event_type, actor_user_id, session_id, target_role_id,
            resource_id, action_attempted, ip_address, status, old_values, new_values
        ) VALUES (
            'PERMISSION_CHANGE', v_actor_id, v_session_id, NEW.role_id,
            v_resource_id, v_action, v_client_ip, 'SUCCESS', NULL, to_jsonb(NEW)
        );
        RETURN NEW;

    ELSIF (TG_OP = 'DELETE') THEN
        INSERT INTO audit_logs (
            event_type, actor_user_id, session_id, target_role_id,
            resource_id, action_attempted, ip_address, status, old_values, new_values
        ) VALUES (
            'PERMISSION_CHANGE', v_actor_id, v_session_id, OLD.role_id,
            v_resource_id, v_action, v_client_ip, 'SUCCESS', to_jsonb(OLD), NULL
        );
        RETURN OLD;
    END IF;

    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_role_permissions ON role_permissions;
CREATE TRIGGER trg_audit_role_permissions
AFTER INSERT OR DELETE ON role_permissions
FOR EACH ROW EXECUTE FUNCTION fn_audit_role_permissions();


-- 3. Функція реєстрації спроби входу в систему (LOGIN: SUCCESS / FAILED)
CREATE OR REPLACE FUNCTION log_login_attempt(
    p_username      VARCHAR,
    p_password_hash TEXT,
    p_ip_address    INET,
    p_session_id    VARCHAR DEFAULT NULL
)
RETURNS BOOLEAN AS $$
DECLARE
    v_user_id       INT;
    v_stored_hash   TEXT;
    v_is_active     BOOLEAN;
BEGIN
    SELECT user_id, password_hash, is_active
      INTO v_user_id, v_stored_hash, v_is_active
      FROM users
     WHERE username = p_username;

    IF v_user_id IS NOT NULL AND v_is_active = TRUE AND v_stored_hash = p_password_hash THEN
        INSERT INTO audit_logs (
            event_type, actor_user_id, attempted_username, session_id, ip_address, status
        ) VALUES (
            'LOGIN', v_user_id, p_username, p_session_id, p_ip_address, 'SUCCESS'
        );
        RETURN TRUE;
    ELSE
        -- При brute-force неіснуючим логіном v_user_id = NULL, але логін пишеться в attempted_username
        INSERT INTO audit_logs (
            event_type, actor_user_id, attempted_username, session_id, ip_address, status
        ) VALUES (
            'LOGIN', v_user_id, p_username, p_session_id, p_ip_address, 'FAILED'
        );
        RETURN FALSE;
    END IF;
END;
$$ LANGUAGE plpgsql;


-- 4. Функція перевірки RBAC-доступу до ресурсу та логування спроби (SUCCESS / DENIED)
CREATE OR REPLACE FUNCTION check_and_log_access(
    p_user_id       INT,
    p_resource_code VARCHAR,
    p_action        VARCHAR,
    p_ip_address    INET,
    p_session_id    VARCHAR DEFAULT NULL
)
RETURNS BOOLEAN AS $$
DECLARE
    v_resource_id INT;
    v_has_access  BOOLEAN := FALSE;
BEGIN
    SELECT resource_id
      INTO v_resource_id
      FROM resources
     WHERE resource_code = p_resource_code;

    IF v_resource_id IS NOT NULL THEN
        SELECT EXISTS (
            SELECT 1
              FROM users u
              JOIN user_roles ur       ON ur.user_id = u.user_id
              JOIN role_permissions rp ON rp.role_id = ur.role_id
              JOIN permissions p       ON p.permission_id = rp.permission_id
             WHERE u.user_id = p_user_id
               AND u.is_active = TRUE
               AND ur.is_active = TRUE
               AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
               AND p.resource_id = v_resource_id
               AND p.action = p_action
        ) INTO v_has_access;
    END IF;

    INSERT INTO audit_logs (
        event_type, actor_user_id, session_id, resource_id, action_attempted, ip_address, status
    ) VALUES (
        'ACCESS_ATTEMPT',
        p_user_id,
        p_session_id,
        v_resource_id,
        p_action,
        p_ip_address,
        CASE WHEN v_has_access THEN 'SUCCESS' ELSE 'DENIED' END
    );

    RETURN v_has_access;
END;
$$ LANGUAGE plpgsql;


-- 5. Збережена процедура призначення ролі з передачею IP та сесії у тригер
CREATE OR REPLACE PROCEDURE assign_user_role(
    p_actor_id       INT,
    p_target_user_id INT,
    p_role_id        INT,
    p_ip_address     INET,
    p_session_id     VARCHAR DEFAULT NULL,
    p_expires_at     TIMESTAMPTZ DEFAULT NULL
)
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM set_config('app.actor_user_id', COALESCE(p_actor_id::TEXT, ''), true);
    PERFORM set_config('app.client_ip', p_ip_address::TEXT, true);
    PERFORM set_config('app.session_id', COALESCE(p_session_id, ''), true);

    INSERT INTO user_roles (user_id, role_id, assigned_by, expires_at, is_active)
    VALUES (p_target_user_id, p_role_id, p_actor_id, p_expires_at, TRUE);
END;
$$;
