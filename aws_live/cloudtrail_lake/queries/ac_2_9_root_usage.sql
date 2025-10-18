SELECT eventTime, sourceIPAddress, userAgent
FROM cloudtrail
WHERE userIdentity.type = 'Root'
  AND eventTime > current_timestamp - INTERVAL '30' day;

