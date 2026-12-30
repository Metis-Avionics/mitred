# NC-B1-3 — user_saml open redirect via RelayState
Candidate: SAMLController assertionConsumerService redirect.
Gate D: DUPLICATE — HackerOne disclosed #2263044 "Open redirect in user_saml via RelayState parameter" (local disclosed corpus, programme=Nextcloud).
Gate C: fixed form at HEAD — login() isTrustedUrl-validates originalUrl; ACS redirect target comes from the encrypted saml_data cookie (OriginalUrl), no RelayState key is written into that cookie. Classification: version-specific behaviour (pre-fix only).
suppression_allowed=false
