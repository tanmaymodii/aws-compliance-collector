SELECT eventTime, userIdentity.arn AS actor, eventName, requestParameters
FROM cloudtrail
WHERE eventSource='iam.amazonaws.com'
  AND eventName IN ('CreatePolicy','AttachRolePolicy','PutRolePolicy','PassRole')
  AND eventTime > current_timestamp - INTERVAL '30' day
  AND userIdentity.arn NOT LIKE '%:role/<YourAdminRolePrefix>%';
