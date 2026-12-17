-- ============================================================================
-- 01_schema.sql: Створення таблиць, обмежень цілісності та індексів (PostgreSQL)
-- ============================================================================

DROP TABLE IF EXISTS audit_logs CASCADE;
DROP TABLE IF EXISTS role_permissions CASCADE;
DROP TABLE IF EXISTS user_roles CASCADE;
DROP TABLE IF EXISTS permissions CASCADE;
DROP TABLE IF EXISTS resources CASCADE;
DROP TABLE IF EXISTS roles CASCADE;
DROP TABLE IF EXISTS users CASCADE;

-- 1. Користувачі системи
CREATE TABLE users (
    user_id       SERIAL PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    email         VARCHAR(120) NOT NULL UNIQUE,
    password_hash TEXT         NOT NULL,
    department    VARCHAR(100),
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- 2. Ролі доступу
CREATE TABLE roles (
    role_id       SERIAL PRIMARY KEY,
    role_name     VARCHAR(50) NOT NULL UNIQUE,
    description   TEXT,
    is_privileged BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Захищені ресурси системи
CREATE TABLE resources (
    resource_id       SERIAL PRIMARY KEY,
    resource_code     VARCHAR(100) NOT NULL UNIQUE,
    resource_name     VARCHAR(150) NOT NULL,
    resource_type     VARCHAR(50)  NOT NULL CHECK (resource_type IN ('API', 'TABLE', 'FILE', 'MODULE')),
    sensitivity_level SMALLINT     NOT NULL DEFAULT 1 CHECK (sensitivity_level BETWEEN 1 AND 3)
);

-- 4. Атомарні дозволи (ресурс + дія)
CREATE TABLE permissions (
    permission_id   SERIAL PRIMARY KEY,
    resource_id     INT          NOT NULL REFERENCES resources(resource_id) ON DELETE CASCADE,
    action          VARCHAR(30)  NOT NULL CHECK (action IN ('READ', 'CREATE', 'UPDATE', 'DELETE', 'GRANT')),
    permission_code VARCHAR(120) NOT NULL UNIQUE,
    description     TEXT,
    CONSTRAINT uq_resource_action UNIQUE (resource_id, action)
);

-- 5. Зв'язок користувач-роль із підтримкою історії та відкликання
CREATE TABLE user_roles (
    user_role_id SERIAL PRIMARY KEY,
    user_id      INT         NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role_id      INT         NOT NULL REFERENCES roles(role_id) ON DELETE RESTRICT,
    assigned_by  INT         REFERENCES users(user_id) ON DELETE SET NULL,
    assigned_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ,
    is_active    BOOLEAN     NOT NULL DEFAULT TRUE,
    revoked_at   TIMESTAMPTZ,
    revoked_by   INT         REFERENCES users(user_id) ON DELETE SET NULL,

    CONSTRAINT chk_user_role_revocation CHECK (
        (is_active = TRUE  AND revoked_at IS NULL AND revoked_by IS NULL) OR
        (is_active = FALSE AND revoked_at IS NOT NULL)
    )
);

-- Часткове обмеження унікальності: однакова роль не може бути активною двічі
CREATE UNIQUE INDEX uq_active_user_role
    ON user_roles (user_id, role_id)
    WHERE is_active = TRUE;

-- 6. Зв'язок роль-дозвіл
CREATE TABLE role_permissions (
    role_id       INT         NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
    permission_id INT         NOT NULL REFERENCES permissions(permission_id) ON DELETE CASCADE,
    granted_by    INT         REFERENCES users(user_id) ON DELETE SET NULL,
    granted_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (role_id, permission_id)
);

-- 7. Журнал аудиту подій безпеки
CREATE TABLE audit_logs (
    log_id             BIGSERIAL PRIMARY KEY,
    event_type         VARCHAR(40)  NOT NULL CHECK (
        event_type IN ('LOGIN', 'ACCESS_ATTEMPT', 'ROLE_ASSIGN', 'ROLE_REVOKE', 'PERMISSION_CHANGE')
    ),
    actor_user_id      INT          REFERENCES users(user_id) ON DELETE SET NULL,
    attempted_username VARCHAR(50),
    session_id         VARCHAR(100),
    target_user_id     INT          REFERENCES users(user_id) ON DELETE SET NULL,
    target_role_id     INT          REFERENCES roles(role_id) ON DELETE SET NULL,
    resource_id        INT          REFERENCES resources(resource_id) ON DELETE SET NULL,
    action_attempted   VARCHAR(30),
    ip_address         INET         NOT NULL,
    status             VARCHAR(20)  NOT NULL CHECK (status IN ('SUCCESS', 'DENIED', 'FAILED')),
    old_values         JSONB,
    new_values         JSONB,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- Індекси для швидкого аналізу логів та виявлення аномалій
CREATE INDEX idx_audit_created_at         ON audit_logs (created_at);
CREATE INDEX idx_audit_actor_time         ON audit_logs (actor_user_id, created_at);
CREATE INDEX idx_audit_ip_time            ON audit_logs (ip_address, created_at);
CREATE INDEX idx_audit_attempted_user     ON audit_logs (attempted_username, created_at);
CREATE INDEX idx_audit_event_status       ON audit_logs (event_type, status);
