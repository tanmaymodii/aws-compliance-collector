SELECT userIdentity.accountId, requestParameters.userName AS user, t.value AS expires_on
FROM cloudtrail, UNNEST(requestParameters.tags) t
WHERE eventSource='iam.amazonaws.com' AND eventName='CreateUser'
  AND t.key='expires_on'
  AND from_iso8601_timestamp(t.value) < current_timestamp
  AND eventTime > current_timestamp - INTERVAL '90' day;
