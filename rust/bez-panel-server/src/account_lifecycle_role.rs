//! Exact effective privileges for separately qualified account-create and rotate roles.
use sqlx::PgPool;
use std::io;
#[derive(Clone, Copy)]
pub(crate) enum OwnerKind {
    Create,
    Rotate,
    SmartDns,
    #[cfg(target_os = "linux")]
    DeleteFixture,
    #[cfg(target_os = "linux")]
    HealthFixture,
}
const CREATE:&str="('accounts','login','INSERT'),('accounts','display_name','INSERT'),('accounts','password_hash','INSERT'),('accounts','role','INSERT'),('accounts','id','SELECT'),('vpn_clients','account_id','INSERT'),('vpn_clients','xray_uuid','INSERT'),('vpn_clients','id','SELECT'),('subscription_tokens','client_id','INSERT'),('subscription_tokens','token','INSERT'),('client_profiles','client_id','INSERT'),('client_profiles','endpoint_id','INSERT'),('client_profiles','client_id','SELECT'),('client_profiles','endpoint_id','SELECT'),('endpoints','id','SELECT'),('endpoints','enabled','SELECT')";
const ROTATE:&str="('accounts','id','SELECT'),('accounts','role','SELECT'),('vpn_clients','id','SELECT'),('vpn_clients','account_id','SELECT'),('subscription_tokens','client_id','SELECT'),('subscription_tokens','enabled','UPDATE'),('subscription_tokens','client_id','INSERT'),('subscription_tokens','token','INSERT')";
#[cfg(target_os = "linux")]
const DELETE_FIXTURE: &str = "('accounts','id','SELECT'),('accounts','role','SELECT')";
const SMART_DNS:&str="('accounts','id','SELECT'),('accounts','role','SELECT'),('vpn_clients','account_id','SELECT'),('smart_dns_clients','account_id','SELECT'),('smart_dns_clients','account_id','INSERT'),('smart_dns_clients','client_id','INSERT'),('smart_dns_clients','enabled','INSERT'),('smart_dns_clients','updated_at','INSERT'),('smart_dns_clients','client_id','UPDATE'),('smart_dns_clients','enabled','UPDATE'),('smart_dns_clients','updated_at','UPDATE')";
#[cfg(target_os = "linux")]
const HEALTH_FIXTURE:&str="('endpoint_health','endpoint_id','SELECT'),('endpoint_health','endpoint_id','INSERT'),('endpoint_health','latency_ms','INSERT'),('endpoint_health','speed_mbps','INSERT'),('endpoint_health','exit_ip','INSERT'),('endpoint_health','pass_count','INSERT'),('endpoint_health','fail_count','INSERT'),('endpoint_health','sites','INSERT'),('endpoint_health','checked_at','INSERT'),('endpoint_health','latency_ms','UPDATE'),('endpoint_health','speed_mbps','UPDATE'),('endpoint_health','exit_ip','UPDATE'),('endpoint_health','pass_count','UPDATE'),('endpoint_health','fail_count','UPDATE'),('endpoint_health','sites','UPDATE'),('endpoint_health','checked_at','UPDATE')";
fn gate(kind: OwnerKind) -> String {
    let allowed_delete = match kind {
        #[cfg(target_os = "linux")]
        OwnerKind::DeleteFixture => true,
        _ => false,
    };
    let(wanted,seq,count)=match kind{
  OwnerKind::Create=>(CREATE,"select pg_get_serial_sequence('public.accounts','id')::regclass::oid as oid union all select pg_get_serial_sequence('public.vpn_clients','id')::regclass::oid union all select pg_get_serial_sequence('public.subscription_tokens','id')::regclass::oid",3),
  OwnerKind::Rotate=>(ROTATE,"select pg_get_serial_sequence('public.subscription_tokens','id')::regclass::oid as oid",1),
  OwnerKind::SmartDns=>(SMART_DNS,"select null::oid as oid where false",0),
 #[cfg(target_os="linux")]
 OwnerKind::DeleteFixture=>(DELETE_FIXTURE,"select null::oid as oid where false",0),
 #[cfg(target_os="linux")]
 OwnerKind::HealthFixture=>(HEALTH_FIXTURE,"select null::oid as oid where false",0),
 };
    format!(
        r#"
with wanted(rel,col,priv) as (values {wanted}),
rels as(select c.oid,c.relname,c.relkind,n.nspname from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace where left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema'),
cols as(select r.oid,r.relname,r.nspname,a.attnum,a.attname from rels r join pg_catalog.pg_attribute a on a.attrelid=r.oid where a.attnum>0 and not a.attisdropped and r.relkind in('r','p','v','m','f')),
allowed_sequences as({seq}),
role as(select oid from pg_catalog.pg_roles where rolname=current_user and not rolsuper and not rolcreaterole and not rolcreatedb and not rolbypassrls and not rolreplication)
select current_user=session_user and exists(select 1 from role)
and not exists(select 1 from pg_catalog.pg_auth_members m join role r on m.member=r.oid)
and not exists(select 1 from pg_catalog.pg_namespace n where left(n.nspname,3)<>'pg_' and n.nspname<>'information_schema' and has_schema_privilege(current_user,n.oid,'CREATE'))
and not has_database_privilege(current_user,current_database(),'CREATE')
and not exists(select 1 from wanted w where not exists(select 1 from cols c where c.nspname='public' and c.relname=w.rel and c.attname=w.col and has_column_privilege(current_user,c.oid,c.attnum,w.priv)))
and not exists(select 1 from cols c cross join (values('SELECT'),('INSERT'),('UPDATE'),('REFERENCES')) p(priv) where has_column_privilege(current_user,c.oid,c.attnum,p.priv) and not exists(select 1 from wanted w where c.nspname='public' and w.rel=c.relname and w.col=c.attname and w.priv=p.priv))
and (not {allowed_delete} or has_table_privilege(current_user,'public.accounts','DELETE'))
and not exists(select 1 from rels r cross join (values('SELECT'),('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE'),('REFERENCES'),('TRIGGER')) p(priv) where r.relkind in('r','p','v','m','f') and has_table_privilege(current_user,r.oid,p.priv) and not({allowed_delete} and r.nspname='public' and r.relname='accounts' and p.priv='DELETE'))
and (select count(distinct oid)={count} from allowed_sequences)
and not exists(select 1 from allowed_sequences s where s.oid is null or not has_sequence_privilege(current_user,s.oid,'USAGE'))
and not exists(select 1 from rels r cross join(values('USAGE'),('SELECT'),('UPDATE')) p(priv) where r.relkind='S' and has_sequence_privilege(current_user,r.oid,p.priv) and not(p.priv='USAGE' and exists(select 1 from allowed_sequences s where s.oid=r.oid)))
and not exists(select 1 from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace where n.nspname not in('pg_catalog','information_schema') and p.prosecdef and has_function_privilege(current_user,p.oid,'EXECUTE'))
"#
    )
}
pub(crate) async fn qualify(pool: &PgPool, kind: OwnerKind) -> io::Result<()> {
    match sqlx::query_scalar::<_, bool>(&gate(kind))
        .fetch_one(pool)
        .await
    {
        Ok(true) => Ok(()),
        _ => Err(io::Error::other(
            "native lifecycle requires exact separately scoped role",
        )),
    }
}
