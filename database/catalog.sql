-- SPDX-License-Identifier: MPL-2.0
-- Definition/privilege drift, not row contents. Stable ordering; temporary/system schemas excluded.
WITH namespaces AS (
 SELECT oid,nspname,nspowner,nspacl FROM pg_namespace
 WHERE nspname NOT LIKE 'pg_%' AND nspname<>'information_schema'
), items AS (
 SELECT 'schema'::text AS kind,n.nspname AS name,
 jsonb_build_array(pg_get_userbyid(n.nspowner),n.nspacl)::text AS definition FROM namespaces n
 UNION ALL
 SELECT 'relation',n.nspname||'.'||c.relname,
 -- pg_dump/restore may collapse this table's explicit owner-default ACL to NULL.
 -- Keep the legacy explicit form in the fingerprint; never replace a non-NULL ACL.
 jsonb_build_array(c.relkind,pg_get_userbyid(c.relowner),
 CASE WHEN n.nspname='imperium_migrations' AND c.relname='audit' AND c.relkind='r' AND c.relacl IS NULL
      THEN acldefault('r',c.relowner) ELSE c.relacl END,c.relrowsecurity,c.relforcerowsecurity,
 CASE WHEN c.relkind IN('v','m')THEN pg_get_viewdef(c.oid,true)ELSE NULL END,obj_description(c.oid,'pg_class'))::text
 FROM pg_class c JOIN namespaces n ON n.oid=c.relnamespace WHERE c.relkind IN('r','p','v','m','S','f')
 UNION ALL
 SELECT 'column',n.nspname||'.'||c.relname||'.'||a.attnum::text,
 jsonb_build_array(a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,a.attacl,
 pg_get_expr(d.adbin,d.adrelid),col_description(c.oid,a.attnum))::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN namespaces n ON n.oid=c.relnamespace
 LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL
 SELECT 'constraint',n.nspname||'.'||c.relname||'.'||k.conname,
 jsonb_build_array(pg_get_constraintdef(k.oid,true),k.convalidated,k.condeferrable,k.condeferred)::text
 FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN namespaces n ON n.oid=c.relnamespace
 UNION ALL
 SELECT 'index',n.nspname||'.'||c.relname,
 jsonb_build_array(pg_get_indexdef(i.indexrelid),i.indisvalid,i.indisready,i.indislive)::text
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN namespaces n ON n.oid=c.relnamespace
 UNION ALL
 SELECT 'function',n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')',
 jsonb_build_array(pg_get_userbyid(p.proowner),p.proacl,pg_get_functiondef(p.oid))::text
 FROM pg_proc p JOIN namespaces n ON n.oid=p.pronamespace WHERE p.prokind IN('f','p')
 UNION ALL
 SELECT 'trigger',n.nspname||'.'||c.relname||'.'||t.tgname,
 jsonb_build_array(pg_get_triggerdef(t.oid,true),t.tgenabled)::text
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN namespaces n ON n.oid=c.relnamespace WHERE NOT t.tgisinternal
 UNION ALL
 SELECT 'policy',n.nspname||'.'||c.relname||'.'||p.polname,
 jsonb_build_array(p.polcmd,p.polpermissive,p.polroles,pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid))::text
 FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN namespaces n ON n.oid=c.relnamespace
 UNION ALL
 SELECT 'default_acl',pg_get_userbyid(d.defaclrole)||'.'||coalesce(n.nspname,'GLOBAL')||'.'||d.defaclobjtype::text,
 d.defaclacl::text FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace
 WHERE d.defaclnamespace=0 OR n.oid IN(SELECT oid FROM namespaces)
 UNION ALL
 SELECT 'role',r.rolname,jsonb_build_array(r.rolsuper,r.rolbypassrls,r.rolinherit,r.rolcreatedb,r.rolcreaterole,r.rolcanlogin,r.rolconnlimit)::text
 FROM pg_roles r WHERE r.rolname IN(__ROLE_NAMES__)
 UNION ALL
 SELECT 'membership',member.rolname||'.'||parent.rolname,jsonb_build_array(m.admin_option,m.inherit_option,m.set_option)::text
 FROM pg_auth_members m JOIN pg_roles parent ON parent.oid=m.roleid JOIN pg_roles member ON member.oid=m.member
 WHERE member.rolname IN(__ROLE_NAMES__)OR parent.rolname IN(__ROLE_NAMES__)
)
SELECT kind,name,definition FROM items ORDER BY kind,name,definition;
