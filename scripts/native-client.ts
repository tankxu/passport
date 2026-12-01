// Offline admin tool: prints reviewable SQL, never reads credentials or contacts D1.
import { pathToFileURL } from 'node:url';

export function nativeClientSQL(action: string, id: string, redirect?: string): string {
  if (!id || !/^[a-z][a-z0-9._-]{0,95}$/.test(id)) throw Error('Invalid client id');
  if (action === 'disable' && !redirect) return `UPDATE oauthClient SET disabled=1, updatedAt=CURRENT_TIMESTAMP WHERE clientId='${id}' AND applicationType='native';`;
  if (action !== 'register' || !redirect || !/^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+:\/[A-Za-z0-9_-]+$/.test(redirect)) throw Error('Usage: register ID reverse.domain:/callback | disable ID');
  // Better Auth 1.7 uses URL.host as the sector. All hostless redirects would share
  // a sector; reserve it permanently for the first client, including when disabled.
  // A conflict produces a NOT NULL error rather than silently updating another RP.
  return `INSERT INTO oauthClient (id,clientId,name,redirectUris,scopes,grantTypes,responseTypes,
    applicationType,tokenEndpointAuthMethod,subjectType,requirePKCE,skipConsent,disabled,createdAt,updatedAt)
    VALUES (CASE WHEN EXISTS (SELECT 1 FROM oauthClient WHERE subjectType='pairwise'
      AND json_extract(redirectUris,'$[0]') NOT LIKE 'https://%' AND json_extract(redirectUris,'$[0]') NOT LIKE 'http://%') THEN NULL ELSE lower(hex(randomblob(16))) END,
    '${id}','${id}','${JSON.stringify([redirect])}','["openid","offline_access"]','["authorization_code","refresh_token"]','["code"]',
    'native','none','pairwise',1,0,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [action, id, redirect] = process.argv.slice(2);
  console.log(nativeClientSQL(action, id, redirect));
}
