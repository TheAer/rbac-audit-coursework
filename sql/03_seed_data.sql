-- ============================================================================
-- 03_seed_data.sql: Тестові довідники, ~1100 фонових подій та 4 типи аномалій
-- ============================================================================

-- Очищення всіх таблиць зі скиданням лічильників ID перед повторним запуском
TRUNCATE TABLE audit_logs, role_permissions, user_roles, permissions, resources, roles, users
RESTART IDENTITY CASCADE;

-- 1. Користувачі системи (15 облікових записів)
INSERT INTO users (username, email, password_hash, department, is_active) VALUES
('admin_ivan',     'ivan.admin@company.ua',     'hash_admin_01',   'IT Security',       TRUE), -- ID 1 (Адмін)
('sec_olena',      'olena.sec@company.ua',      'hash_sec_02',     'InfoSec Audit',     TRUE), -- ID 2 (Аудитор)
('hr_maria',       'maria.hr@company.ua',       'hash_hr_03',      'Human Resources',   TRUE), -- ID 3 (Керівник HR)
('fin_petro',      'petro.fin@company.ua',      'hash_fin_04',     'Finance',           TRUE), -- ID 4 (Фін. менеджер)
('dev_andriy',     'andriy.dev@company.ua',     'hash_dev_05',     'Engineering',       TRUE), -- ID 5
('dev_taras',      'taras.dev@company.ua',      'hash_dev_06',     'Engineering',       TRUE), -- ID 6 (Порушник: самопризначення)
('analyst_iryna',  'iryna.an@company.ua',       'hash_an_07',      'Analytics',         TRUE), -- ID 7
('sales_oleh',     'oleh.sales@company.ua',     'hash_sales_08',   'Sales',             TRUE), -- ID 8 (Порушник: зміна ролі без прав)
('support_nazar',  'nazar.sup@company.ua',      'hash_sup_09',     'Customer Support',  TRUE), -- ID 9
('qa_sofiia',      'sofiia.qa@company.ua',      'hash_qa_10',      'Quality Assurance', TRUE), -- ID 10
('devops_bohdan',  'bohdan.ops@company.ua',     'hash_ops_11',     'Infrastructure',    TRUE), -- ID 11
('acct_kateryna',  'kateryna.acc@company.ua',   'hash_acc_12',     'Accounting',        TRUE), -- ID 12
('intern_dmytro',  'dmytro.int@company.ua',     'hash_int_13',     'Engineering',       TRUE), -- ID 13 (Порушник: фазинг + адмінка)
('mgr_vitaliy',    'vitaliy.mgr@company.ua',    'hash_mgr_14',     'Operations',        TRUE), -- ID 14
('ops_oksana',     'oksana.ops@company.ua',     'hash_ops_15',     'Operations',        TRUE); -- ID 15

-- 2. Ролі доступу (5 ролей)
INSERT INTO roles (role_name, description, is_privileged) VALUES
('super_admin',        'Повний адміністративний доступ до керування системою та правами', TRUE),  -- ID 1
('security_auditor',   'Перегляд журналів аудиту безпеки та конфігурацій доступу',       TRUE),  -- ID 2
('department_manager', 'Керування даними та звітами свого підрозділу',                    FALSE), -- ID 3
('developer',          'Доступ до робочих репозиторіїв, завдань та тестових середовищ',   FALSE), -- ID 4
('employee',           'Базовий доступ співробітника до внутрішніх порталів',             FALSE); -- ID 5

-- 3. Захищені ресурси (8 ресурсів різних типів та рівнів чутливості)
INSERT INTO resources (resource_code, resource_name, resource_type, sensitivity_level) VALUES
('/api/public/news',       'Корпоративна стрічка новин',          'API',    1), -- ID 1 (Публічний)
('mod.time_tracker',       'Модуль обліку робочого часу',         'MODULE', 1), -- ID 2 (Публічний)
('/api/projects/tasks',    'API керування проєктними завданнями', 'API',    2), -- ID 3 (Внутрішній)
('file.quarterly_reports', 'Квартальні звіти підрозділів',        'FILE',   2), -- ID 4 (Внутрішній)
('db.employees_contacts',  'Довідник контактів співробітників',   'TABLE',  2), -- ID 5 (Внутрішній)
('/api/finance/payroll',   'API нарахування заробітної плати',    'API',    3), -- ID 6 (Конфіденційний)
('db.audit_logs',          'Журнал подій інформаційної безпеки',  'TABLE',  3), -- ID 7 (Конфіденційний)
('mod.iam_admin_panel',    'Панель керування ролями та правами',  'MODULE', 3); -- ID 8 (Конфіденційний)

-- 4. Атомарні дозволи (14 дозволів)
INSERT INTO permissions (resource_id, action, permission_code, description) VALUES
(1, 'READ',   'news:read',        'Читання новин компанії'),                       -- ID 1
(2, 'READ',   'timetracker:read', 'Перегляд власного трекера часу'),               -- ID 2
(2, 'UPDATE', 'timetracker:upd',  'Внесення відпрацьованих годин'),                -- ID 3
(3, 'READ',   'tasks:read',       'Перегляд списку завдань'),                      -- ID 4
(3, 'CREATE', 'tasks:create',     'Створення нових завдань'),                      -- ID 5
(3, 'UPDATE', 'tasks:update',     'Оновлення статусу завдань'),                    -- ID 6
(4, 'READ',   'reports:read',     'Читання квартальних звітів'),                   -- ID 7
(4, 'CREATE', 'reports:create',   'Завантаження нових звітів'),                    -- ID 8
(5, 'READ',   'contacts:read',    'Перегляд контактів працівників'),               -- ID 9
(6, 'READ',   'payroll:read',     'Перегляд відомостей зарплат'),                 -- ID 10
(6, 'UPDATE', 'payroll:update',   'Редагування виплат та бонусів'),                -- ID 11
(7, 'READ',   'audit:read',       'Читання логів безпеки'),                        -- ID 12
(8, 'READ',   'iam:read',         'Перегляд матриці ролей'),                       -- ID 13
(8, 'GRANT',  'iam:grant',        'Призначення та відкликання ролей');             -- ID 14

-- 5. Зв'язок роль-дозвіл (спрацює тригер trg_audit_role_permissions)
SELECT set_config('app.actor_user_id', '1', true);
SELECT set_config('app.client_ip', '10.10.0.10', true);

INSERT INTO role_permissions (role_id, permission_id, granted_by) VALUES
-- employee (ID 5): новини, трекер, контакти
(5, 1, 1), (5, 2, 1), (5, 3, 1), (5, 9, 1),
-- developer (ID 4): базові + завдання
(4, 1, 1), (4, 2, 1), (4, 3, 1), (4, 4, 1), (4, 5, 1), (4, 6, 1), (4, 9, 1),
-- department_manager (ID 3): базові + завдання + звіти + перегляд зарплат відділу
(3, 1, 1), (3, 2, 1), (3, 4, 1), (3, 7, 1), (3, 8, 1), (3, 9, 1), (3, 10, 1),
-- security_auditor (ID 2): читання логів безпеки та IAM
(2, 1, 1), (2, 7, 1), (2, 9, 1), (2, 12, 1), (2, 13, 1),
-- super_admin (ID 1): повний доступ до всіх 14 дозволів
(1, 1, 1), (1, 2, 1), (1, 3, 1), (1, 4, 1), (1, 5, 1), (1, 6, 1), (1, 7, 1),
(1, 8, 1), (1, 9, 1), (1, 10, 1), (1, 11, 1), (1, 12, 1), (1, 13, 1), (1, 14, 1);

-- 6. Штатні призначення ролей користувачам (спрацює тригер trg_audit_user_roles)
INSERT INTO user_roles (user_id, role_id, assigned_by, is_active) VALUES
(1,  1, 1, TRUE), -- admin_ivan -> super_admin
(2,  2, 1, TRUE), -- sec_olena -> security_auditor
(3,  3, 1, TRUE), -- hr_maria -> department_manager
(4,  3, 1, TRUE), -- fin_petro -> department_manager
(5,  4, 1, TRUE), -- dev_andriy -> developer
(6,  4, 1, TRUE), -- dev_taras -> developer
(7,  4, 1, TRUE), -- analyst_iryna -> developer
(8,  5, 1, TRUE), -- sales_oleh -> employee
(9,  5, 1, TRUE), -- support_nazar -> employee
(10, 4, 1, TRUE), -- qa_sofiia -> developer
(11, 4, 1, TRUE), -- devops_bohdan -> developer
(12, 3, 1, TRUE), -- acct_kateryna -> department_manager
(13, 5, 1, TRUE), -- intern_dmytro -> employee
(14, 3, 1, TRUE), -- mgr_vitaliy -> department_manager
(15, 5, 1, TRUE); -- ops_oksana -> employee

-- Демонстрація історії ролей та роботи часткового індексу:
-- спочатку відкликана роль (is_active = FALSE), а потім повторно призначена активна (is_active = TRUE)
INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at, is_active, revoked_at, revoked_by)
VALUES (5, 3, 1, NOW() - INTERVAL '30 days', FALSE, NOW() - INTERVAL '15 days', 1);

INSERT INTO user_roles (user_id, role_id, assigned_by, is_active)
VALUES (5, 3, 1, TRUE);

-- 7. Генерація 1100 фонових записів звичайної денної активності (за останні 14 днів)
INSERT INTO audit_logs (
    event_type, actor_user_id, attempted_username, session_id,
    resource_id, action_attempted, ip_address, status, created_at
)
SELECT
    CASE WHEN g % 5 = 0 THEN 'LOGIN' ELSE 'ACCESS_ATTEMPT' END AS event_type,
    u.user_id,
    u.username,
    'sess_norm_' || (g % 120) AS session_id,
    CASE WHEN g % 5 = 0 THEN NULL ELSE (1 + (g % 5)) END AS resource_id, -- публічні/внутрішні ресурси (1..5)
    CASE WHEN g % 5 = 0 THEN NULL ELSE 'READ' END AS action_attempted,
    ('10.10.' || (1 + (g % 4)) || '.' || (10 + (g % 200)))::INET AS ip_address,
    'SUCCESS' AS status,
    (DATE_TRUNC('day', NOW() - ((g % 14) || ' days')::INTERVAL)
     + INTERVAL '9 hours'
     + ((g % 530) || ' minutes')::INTERVAL) AS created_at
FROM generate_series(1, 1100) AS g
JOIN users u ON u.user_id = (1 + (g % 15));

-- ============================================================================
-- 8. ПІДСАДЖЕНІ АНОМАЛІЇ (4 сценарії підвищення привілеїв)
-- ============================================================================

-- АНОМАЛІЯ 1: Самопризначення прав адміністратора (actor_user_id = target_user_id + is_privileged)
-- Кейс 1А: dev_taras (ID 6) видав сам собі super_admin (ID 1), а через 12 хв зняв роль, щоб замести сліди
INSERT INTO audit_logs (
    event_type, actor_user_id, session_id, target_user_id, target_role_id,
    ip_address, status, new_values, created_at
) VALUES (
    'ROLE_ASSIGN', 6, 'sess_hijack_601', 6, 1,
    '10.10.4.77', 'SUCCESS',
    '{"user_id": 6, "role_id": 1, "is_active": true}'::JSONB,
    NOW() - INTERVAL '2 days' + INTERVAL '14 hours 10 minutes'
), (
    'ROLE_REVOKE', 6, 'sess_hijack_601', 6, 1,
    '10.10.4.77', 'SUCCESS',
    '{"user_id": 6, "role_id": 1, "is_active": false}'::JSONB,
    NOW() - INTERVAL '2 days' + INTERVAL '14 hours 22 minutes'
);

-- Кейс 1Б: intern_dmytro (ID 13) призначив собі привілейовану роль security_auditor (ID 2)
INSERT INTO audit_logs (
    event_type, actor_user_id, session_id, target_user_id, target_role_id,
    ip_address, status, new_values, created_at
) VALUES (
    'ROLE_ASSIGN', 13, 'sess_rogue_130', 13, 2,
    '185.220.101.45', 'SUCCESS',
    '{"user_id": 13, "role_id": 2, "is_active": true}'::JSONB,
    NOW() - INTERVAL '1 day' + INTERVAL '16 hours 45 minutes'
);

-- АНОМАЛІЯ 2: Позачергова або нетипова зміна ролі (нічний час / виконавець без адмін-прав)
-- Кейс 2А: sales_oleh (ID 8, звичайний employee) о 03:17 ночі видає роль department_manager (ID 3) користувачу support_nazar (ID 9)
INSERT INTO audit_logs (
    event_type, actor_user_id, session_id, target_user_id, target_role_id,
    ip_address, status, new_values, created_at
) VALUES (
    'ROLE_ASSIGN', 8, 'sess_night_808', 9, 3,
    '10.10.2.199', 'SUCCESS',
    '{"user_id": 9, "role_id": 3, "is_active": true}'::JSONB,
    DATE_TRUNC('day', NOW() - INTERVAL '3 days') + INTERVAL '03 hours 17 minutes'
);

-- Кейс 2Б: admin_ivan (ID 1) виконує зміну прав о 02:44 ночі з нетипової зовнішньої IP-адреси
INSERT INTO audit_logs (
    event_type, actor_user_id, session_id, target_user_id, target_role_id,
    ip_address, status, new_values, created_at
) VALUES (
    'ROLE_ASSIGN', 1, 'sess_night_101', 11, 1,
    '91.203.14.88', 'SUCCESS',
    '{"user_id": 11, "role_id": 1, "is_active": true}'::JSONB,
    DATE_TRUNC('day', NOW() - INTERVAL '1 day') + INTERVAL '02 hours 44 minutes'
);

-- АНОМАЛІЯ 3: Звернення до конфіденційних ресурсів поза наданими правами
INSERT INTO audit_logs (
    event_type, actor_user_id, session_id, resource_id, action_attempted,
    ip_address, status, created_at
) VALUES
( 'ACCESS_ATTEMPT', 5,  'sess_unauth_501', 6, 'READ',   '10.10.1.55', 'DENIED', NOW() - INTERVAL '4 days' + INTERVAL '11 hours 20 minutes' ),
( 'ACCESS_ATTEMPT', 5,  'sess_unauth_501', 6, 'UPDATE', '10.10.1.55', 'DENIED', NOW() - INTERVAL '4 days' + INTERVAL '11 hours 21 minutes' ),
( 'ACCESS_ATTEMPT', 8,  'sess_unauth_802', 7, 'READ',   '10.10.2.88', 'DENIED', NOW() - INTERVAL '2 days' + INTERVAL '15 hours 05 minutes' ),
( 'ACCESS_ATTEMPT', 13, 'sess_unauth_131', 8, 'GRANT',  '10.10.3.41', 'DENIED', NOW() - INTERVAL '1 day'  + INTERVAL '10 hours 12 minutes' );

-- АНОМАЛІЯ 4: Серія відмов у доступі за короткий час (Brute-force та перебір ресурсів)
-- Кейс 4А: Brute-force входу по неіснуючих логінах (actor_user_id IS NULL, attempted_username заповнено) — 10 спроб за 90 секунд
INSERT INTO audit_logs (
    event_type, actor_user_id, attempted_username, session_id,
    ip_address, status, created_at
)
SELECT
    'LOGIN',
    NULL,
    (ARRAY['admin', 'root', 'super_admin', 'sysadmin', 'administrator'])[1 + (i % 5)],
    'sess_bf_ext_99',
    '192.168.99.200'::INET,
    'FAILED',
    (NOW() - INTERVAL '6 hours') + (i * INTERVAL '9 seconds')
FROM generate_series(1, 10) AS i;

-- Кейс 4Б: Brute-force підбір пароля до реального адміністратора admin_ivan (ID 1) — 8 спроб за 56 секунд
INSERT INTO audit_logs (
    event_type, actor_user_id, attempted_username, session_id,
    ip_address, status, created_at
)
SELECT
    'LOGIN',
    1,
    'admin_ivan',
    'sess_bf_ivan_77',
    '91.203.14.88'::INET,
    'FAILED',
    (NOW() - INTERVAL '5 hours') + (i * INTERVAL '7 seconds')
FROM generate_series(1, 8) AS i;

-- Кейс 4В: Серія відмов у доступі (ACCESS_ATTEMPT -> DENIED) користувачем intern_dmytro (ID 13) — 9 спроб за 45 секунд
INSERT INTO audit_logs (
    event_type, actor_user_id, session_id, resource_id, action_attempted,
    ip_address, status, created_at
)
SELECT
    'ACCESS_ATTEMPT',
    13,
    'sess_fuzz_13',
    6 + (i % 3),
    'DELETE',
    '10.10.3.41'::INET,
    'DENIED',
    (NOW() - INTERVAL '3 hours') + (i * INTERVAL '5 seconds')
FROM generate_series(1, 9) AS i;
