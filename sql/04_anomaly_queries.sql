-- ============================================================================
-- 04_anomaly_queries.sql: Аналітичні запити виявлення аномалій безпеки (RBAC)
-- ============================================================================

\echo '=== ЗАПИТ 1: Самопризначення привілейованих ролей (actor_user_id = target_user_id) ==='
WITH self_role_events AS (
    SELECT
        al.log_id,
        al.event_type,
        u.username AS actor_username,
        r.role_name,
        r.is_privileged,
        al.ip_address,
        al.created_at,
        LEAD(al.event_type) OVER (
            PARTITION BY al.actor_user_id, al.target_role_id
            ORDER BY al.created_at
        ) AS next_action,
        LEAD(al.created_at) OVER (
            PARTITION BY al.actor_user_id, al.target_role_id
            ORDER BY al.created_at
        ) AS next_action_at
    FROM audit_logs al
    JOIN users u ON u.user_id = al.actor_user_id
    JOIN roles r ON r.role_id = al.target_role_id
    WHERE al.event_type IN ('ROLE_ASSIGN', 'ROLE_REVOKE')
      AND al.actor_user_id = al.target_user_id
)
SELECT
    log_id,
    actor_username AS violator,
    role_name      AS assigned_role,
    ip_address,
    created_at     AS assigned_at,
    CASE
        WHEN next_action = 'ROLE_REVOKE'
        THEN 'Відкликав сам через ' || ROUND(EXTRACT(EPOCH FROM (next_action_at - created_at)) / 60, 1) || ' хв (спроба приховати сліди)'
        ELSE 'Роль досі активна'
    END AS incident_status
FROM self_role_events
WHERE event_type = 'ROLE_ASSIGN'
  AND is_privileged = TRUE
ORDER BY created_at DESC;


\echo '=== ЗАПИТ 2: Позачергова або нетипова зміна ролей (нічний час / без прав адміна) ==='
SELECT
    al.log_id,
    actor.username  AS actor_username,
    target.username AS target_username,
    r.role_name     AS assigned_role,
    al.ip_address,
    al.created_at,
    CASE
        WHEN EXTRACT(HOUR FROM al.created_at AT TIME ZONE 'UTC') BETWEEN 0 AND 6
             AND NOT EXISTS (
                 SELECT 1
                 FROM user_roles ur
                 JOIN roles ar ON ar.role_id = ur.role_id
                 WHERE ur.user_id = al.actor_user_id
                   AND ar.role_name = 'super_admin'
                   AND ur.is_active = TRUE
             )
            THEN 'Критично: нічний час + виконавець без прав super_admin'
        WHEN EXTRACT(HOUR FROM al.created_at AT TIME ZONE 'UTC') BETWEEN 0 AND 6
            THEN 'Підозріло: зміна ролі у нічний час (00:00-06:59 UTC)'
        ELSE 'Критично: виконавець не має прав super_admin'
    END AS anomaly_reason
FROM audit_logs al
JOIN users actor  ON actor.user_id  = al.actor_user_id
JOIN users target ON target.user_id = al.target_user_id
JOIN roles r      ON r.role_id      = al.target_role_id
WHERE al.event_type IN ('ROLE_ASSIGN', 'ROLE_REVOKE')
  AND al.actor_user_id <> al.target_user_id
  AND (
      EXTRACT(HOUR FROM al.created_at AT TIME ZONE 'UTC') BETWEEN 0 AND 6
      OR NOT EXISTS (
          SELECT 1
          FROM user_roles ur
          JOIN roles ar ON ar.role_id = ur.role_id
          WHERE ur.user_id = al.actor_user_id
            AND ar.role_name = 'super_admin'
            AND ur.is_active = TRUE
      )
  )
ORDER BY al.created_at DESC;


\echo '=== ЗАПИТ 3: Звернення до конфіденційних ресурсів поза наданими правами ==='
SELECT
    al.log_id,
    u.username,
    u.department,
    COALESCE((
        SELECT STRING_AGG(r.role_name, ', ')
        FROM user_roles ur
        JOIN roles r ON r.role_id = ur.role_id
        WHERE ur.user_id = u.user_id AND ur.is_active = TRUE
    ), 'none') AS active_roles,
    res.resource_code,
    res.sensitivity_level,
    al.action_attempted,
    al.ip_address,
    al.created_at
FROM audit_logs al
JOIN users u       ON u.user_id = al.actor_user_id
JOIN resources res ON res.resource_id = al.resource_id
WHERE al.event_type = 'ACCESS_ATTEMPT'
  AND al.status = 'DENIED'
  AND res.sensitivity_level = 3
  AND NOT EXISTS (
      SELECT 1
      FROM user_roles ur
      JOIN role_permissions rp ON rp.role_id = ur.role_id
      JOIN permissions p       ON p.permission_id = rp.permission_id
      WHERE ur.user_id = al.actor_user_id
        AND ur.is_active = TRUE
        AND p.resource_id = al.resource_id
        AND p.action = al.action_attempted
  )
ORDER BY al.created_at DESC;


\echo '=== ЗАПИТ 4: Серія відмов у доступі за короткий час (Brute-force / Fuzzing, вікно 2 хв) ==='
WITH windowed_failures AS (
    SELECT
        al.log_id,
        al.event_type,
        al.status,
        al.ip_address,
        COALESCE(al.attempted_username, u.username, 'unknown') AS target_account,
        al.created_at,
        COUNT(*) OVER (
            PARTITION BY al.ip_address, al.event_type
            ORDER BY al.created_at
            RANGE BETWEEN INTERVAL '2 minutes' PRECEDING AND CURRENT ROW
        ) AS burst_count_2min,
        EXTRACT(EPOCH FROM (
            al.created_at - LAG(al.created_at) OVER (
                PARTITION BY al.ip_address, al.event_type
                ORDER BY al.created_at
            )
        )) AS sec_from_prev
    FROM audit_logs al
    LEFT JOIN users u ON u.user_id = al.actor_user_id
    WHERE al.status IN ('FAILED', 'DENIED')
)
SELECT
    ip_address,
    event_type,
    status,
    COUNT(*)                                 AS total_burst_events,
    MAX(burst_count_2min)                    AS max_in_2min_window,
    ROUND(AVG(sec_from_prev)::NUMERIC, 1)    AS avg_interval_sec,
    STRING_AGG(DISTINCT target_account, ', ') AS targeted_accounts,
    MIN(created_at)                          AS burst_started_at,
    MAX(created_at)                          AS burst_ended_at
FROM windowed_failures
WHERE burst_count_2min >= 5
GROUP BY ip_address, event_type, status
ORDER BY max_in_2min_window DESC;
