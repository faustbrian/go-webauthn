package postgres

// The current subject index supplies tenant/user/RP order. Do not add a
// credential-ID sort: that would scan/sort an entire dense RP before LIMIT.
// Raw bytea/envelopes remain inside SQL; only an opaque digest, RP and exact
// metadata-consistency result reach the projector. LEFT JOIN preserves broken
// native mappings as failures instead of hiding them from the complete cohort.
const privacyDeviceCurrentSQL = `SELECT c.rp_id,
 rtrim(translate(encode(sha256(c.credential_id),'base64'),'+/','-_'),'='),
 (h.rp_id IS NOT NULL AND r.rp_id IS NOT NULL
 AND c.record @> jsonb_build_object('TenantID',$1::text,'UserID',$2::text,'RPID',c.rp_id,
 'Version',c.version,'ID',replace(encode(c.credential_id,'base64'),chr(10),''),
 'UserHandle',replace(encode(c.user_handle,'base64'),chr(10),''))
 AND c.record->>'Version'=c.version::text) IS TRUE
 FROM webauthn.credentials c
 LEFT JOIN webauthn.user_handles h ON h.rp_id=c.rp_id AND h.user_handle=c.user_handle AND h.tenant_id=c.tenant_id AND h.user_id=c.user_id
 LEFT JOIN webauthn.relying_parties r ON r.rp_id=c.rp_id AND r.tenant_id=c.tenant_id
 WHERE c.tenant_id=$1 AND c.user_id=$2 ORDER BY c.rp_id LIMIT $3::integer`

// Exact native registration metadata is checked against its current protocol
// key and original committed command/fingerprint. A missing/malformed record,
// receipt or current mapping remains a candidate that fails closed. Decoding
// stored native credential IDs is database-local and never portable output.
// Migration 1 makes RP/credential the global native primary key, not tenant.
// Keep that lookup exact; tenant/user remain mandatory validity checks rather
// than alternative lookup keys. A foreign match therefore fails, not absence,
// and sparse candidates cannot select a scan of all other subject credentials.
// Commands are unique by tenant/purpose/command; claims are globally unique by
// command. Their correlated LIMIT 1 lookups preserve missing rows while stopping
// planner pull-up into a scan of unrelated retained command/claim history.
const privacyDeviceStandaloneSQL = `SELECT coalesce(e.after_credential->>'RPID',''),e.record_id,
 (c.rp_id IS NOT NULL AND c.tenant_id=$1 AND c.user_id=$2
 AND e.before_credential IS NULL AND e.anonymous_flow_id IS NULL
 AND e.after_credential @> jsonb_build_object('TenantID',$1::text,'UserID',$2::text,'RPID',c.rp_id,
 'Version',1,'ID',replace(encode(c.credential_id,'base64'),chr(10),''),
 'UserHandle',replace(encode(c.user_handle,'base64'),chr(10),''))
 AND e.after_credential->>'Version'='1'
 AND e.record_id=rtrim(translate(encode(sha256(c.credential_id),'base64'),'+/','-_'),'=')
 AND e.ceremony @> jsonb_build_object('ID',e.ceremony_id,'Intent',
 jsonb_build_object('Kind','create','RPID',c.rp_id,'Context',
 jsonb_build_object('TenantID',$1::text,'UserID',$2::text,'ActorID',e.actor_id)))
 AND e.ceremony_id<>''
 AND claim.fingerprint=e.fingerprint AND NOT claim.retired
 AND j.state='committed' AND j.terminal_class='committed' AND j.result_version=1) IS TRUE,
 (extract(epoch FROM j.terminal_at)*1000000)::bigint
 FROM webauthn.effects e
 LEFT JOIN webauthn.credentials c ON c.rp_id=e.after_credential->>'RPID'
 AND c.credential_id=decode(e.after_credential->>'ID','base64')
 LEFT JOIN LATERAL (
 SELECT native_command.command_id,native_command.tenant_id,native_command.purpose,
 native_command.state,native_command.terminal_class,native_command.result_version,native_command.terminal_at
 FROM identity.commands native_command WHERE native_command.tenant_id=e.tenant_id AND native_command.purpose=e.purpose
 AND native_command.command_id=decode(translate(e.command_id,'-_','+/')||'==','base64') LIMIT 1
 ) j ON true
 LEFT JOIN LATERAL (
 SELECT native_claim.fingerprint,native_claim.retired FROM identity.identity_command_id_claims native_claim
 WHERE native_claim.command_id=j.command_id AND native_claim.tenant_id=j.tenant_id AND native_claim.purpose=j.purpose LIMIT 1
 ) claim ON true
 WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.purpose='webauthn.register'
 ORDER BY e.record_id,e.command_id LIMIT $3::integer`

// The expression index covers both identified and NULL-parent signup effects.
// Neither an options/assertion effect nor another owner's current table can
// establish passkey registration. Exact genuine sources are classified only;
// their device projections remain passkey-owned and are never duplicated here.
// #nosec G101 -- SQL query text that names credential columns; it holds no credential.
const privacyDevicePasskeySQL = `SELECT coalesce(e.after_credential->>'RPID',''),
 coalesce(CASE WHEN c.tenant_id=$1 AND c.user_id=$2
 THEN rtrim(translate(encode(sha256(c.credential_id),'base64'),'+/','-_'),'=') END,''),
 (c.rp_id IS NOT NULL AND c.tenant_id=$1 AND c.user_id=$2 AND e.before_credential IS NULL
 AND e.after_credential @> jsonb_build_object('TenantID',$1::text,'UserID',$2::text,'RPID',c.rp_id,
 'Version',1,'ID',replace(encode(c.credential_id,'base64'),chr(10),''),
 'UserHandle',replace(encode(c.user_handle,'base64'),chr(10),''))
 AND e.after_credential->>'Version'='1'
 AND ((e.user_id=$2 AND e.anonymous_flow_id IS NULL AND e.actor_id=$2)
 OR (e.user_id IS NULL AND e.anonymous_flow_id IS NOT NULL))
 AND e.ceremony @> jsonb_build_object('ID',e.ceremony_id,'Intent',
 jsonb_build_object('Kind','create','RPID',c.rp_id,'Context',
 jsonb_build_object('TenantID',$1::text,'UserID',$2::text,'ActorID',e.actor_id)))
 AND e.ceremony_id<>''
 AND claim.fingerprint=e.fingerprint AND NOT claim.retired
 AND j.state='committed' AND j.terminal_class='committed' AND j.result_version=1) IS TRUE,
 (extract(epoch FROM j.terminal_at)*1000000)::bigint
 FROM webauthn.effects e
 LEFT JOIN webauthn.credentials c ON c.rp_id=e.after_credential->>'RPID'
 AND c.credential_id=decode(e.after_credential->>'ID','base64')
 LEFT JOIN LATERAL (
 SELECT native_command.command_id,native_command.tenant_id,native_command.purpose,
 native_command.state,native_command.terminal_class,native_command.result_version,native_command.terminal_at
 FROM identity.commands native_command WHERE native_command.tenant_id=e.tenant_id AND native_command.purpose=e.purpose
 AND native_command.command_id=decode(translate(e.command_id,'-_','+/')||'==','base64') LIMIT 1
 ) j ON true
 LEFT JOIN LATERAL (
 SELECT native_claim.fingerprint,native_claim.retired FROM identity.identity_command_id_claims native_claim
 WHERE native_claim.command_id=j.command_id AND native_claim.tenant_id=j.tenant_id AND native_claim.purpose=j.purpose LIMIT 1
 ) claim ON true
 WHERE e.tenant_id=$1 AND ((e.after_credential->>'UserID') COLLATE "C")=$2
 AND e.purpose='identity.passkey.register-verify'
 ORDER BY e.command_id LIMIT $3::integer`
