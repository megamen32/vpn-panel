//! Pure projection for the existing admin probe result history.
use serde_json::{json,Value};

#[derive(Debug,PartialEq,Eq)]
pub(super) struct Selection{node:Option<String>,limit:i64}
fn js_space(c:char)->bool{
    matches!(c,'\u{0009}'..='\u{000d}'|' '|'\u{00a0}'|'\u{1680}'|
        '\u{2000}'..='\u{200a}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}'|'\u{feff}')
}
fn parse_int(value:&str)->i64{
    let value=value.trim_start_matches(js_space);
    let (sign,value)=if let Some(value)=value.strip_prefix('-'){(-1,value)}
        else{(1,value.strip_prefix('+').unwrap_or(value))};
    let (radix,value)=if value.starts_with("0x")||value.starts_with("0X"){(16,&value[2..])}else{(10,value)};
    let number=value.chars().take_while(|c|c.is_digit(radix)).fold(0i64,|acc,c|
        acc.saturating_mul(radix as i64).saturating_add(i64::from(c.to_digit(radix).unwrap())));
    sign*number
}
pub(super) fn select(query:Option<&str>)->Selection{
    let mut nodes=Vec::new();let mut limits=Vec::new();
    for (key,value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()){
        match key.as_ref(){"node"=>nodes.push(value.into_owned()),"limit"=>limits.push(value.into_owned()),_=>{}}
    }
    let node=nodes.join(",");
    let limit=limits.join(",");
    Selection{node:(!node.is_empty()).then_some(node),limit:parse_int(if limit.is_empty(){"50"}else{&limit})}
}
impl Selection{
    pub(super) fn admits(&self,filename:&str)->bool{
        filename.ends_with(".json")&&self.node.as_ref().is_none_or(|node|filename.contains(&format!("-{node}-")))
    }
}
/// ISO UTC/offset timestamps emitted by the supported probe owners. Never
/// assume a local timezone for timezone-less legacy strings. Unknown dates
/// have the same ordering sentinel as invalid Node Date.parse values.
fn utc_millis(value:&str)->Option<i64>{
    let b=value.as_bytes();
    if b.len()<10||!value.is_ascii()||b[4]!=b'-'||b[7]!=b'-'{return None}
    let number=|a:usize,z:usize|if b.get(a..z)?.iter().all(u8::is_ascii_digit){value[a..z].parse::<i64>().ok()}else{None};
    let(mut y,m,d)=(number(0,4)?,number(5,7)?,number(8,10)?);
    let days=match m{1|3|5|7|8|10|12=>31,4|6|9|11=>30,2 if y%4==0&&(y%100!=0||y%400==0)=>29,2=>28,_=>0};
    if d<1||d>days{return None}
    y-=i64::from(m<=2);
    let era=y.div_euclid(400);let yoe=y-era*400;
    let doy=(153*(m+if m>2{-3}else{9})+2)/5+d-1;
    let day=era*146097+yoe*365+yoe/4-yoe/100+doy-719468;
    if b.len()==10{return Some(day*86_400_000)}
    if b.len()<17||!matches!(b[10],b'T'|b' ')||b[13]!=b':'{return None}
    let h=number(11,13)?;let min=number(14,16)?;
    if h>=24||min>=60{return None}
    let mut index=16;let mut sec=0;let mut ms=0;
    if b.get(index)==Some(&b':'){sec=number(17,19)?;if sec>=60{return None}index=19;}
    if b.get(index)==Some(&b'.'){
        if index!=19{return None}index+=1;let start=index;
        while b.get(index).is_some_and(u8::is_ascii_digit){index+=1}
        if start==index{return None}
        for (i,digit) in b[start..index].iter().take(3).enumerate(){ms+=i64::from(*digit-b'0')*[100,10,1][i];}
    }
    let offset=if b.get(index..)==Some(b"Z"){0}
        else if b.len()==index+6&&matches!(b[index],b'+'|b'-')&&b[index+3]==b':'{
            let oh=number(index+1,index+3)?;let om=number(index+4,index+6)?;
            if oh>=24||om>=60{return None}
            (if b[index]==b'-'{-1}else{1})*(oh*60+om)
        }else{return None};
    Some(day*86_400_000+h*3_600_000+min*60_000+sec*1000+ms-offset*60_000)
}
pub(super) fn project(selection:&Selection,mut files:Vec<(String,Value)>)->Value{
    // Node's readdir/scandir order is stable for ASCII filenames; preserve
    // that order for equal timestamps before sorting by descending time.
    files.sort_by(|a,b|a.0.cmp(&b.0));
    let mut results=files.into_iter().filter_map(|(name,mut value)|{
        if !selection.admits(&name)||!value.is_object(){return None}
        let time=value["timestamp"].as_str().and_then(utc_millis).unwrap_or(0);
        let object=value.as_object_mut()?;
        object.remove("_sortTime");object.insert("_filename".into(),json!(name));
        Some((time,value))
    }).collect::<Vec<_>>();
    results.sort_by(|a,b|b.0.cmp(&a.0));
    let total=results.len();
    let limit=if selection.limit<0{total.saturating_sub(selection.limit.unsigned_abs() as usize)}
        else{total.min(selection.limit as usize)};
    json!({"results":results.into_iter().take(limit).map(|(_,value)|value).collect::<Vec<_>>(),"total":total})
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn supported_timestamps_and_limit_semantics(){
        assert_eq!(utc_millis("1970-01-01T00:00:00.001Z"),Some(1));
        assert_eq!(utc_millis("1970-01-01T01:00:00.001+01:00"),Some(1));
        assert_eq!(utc_millis("1970-01-01T00:00:00"),None);
        assert_eq!(select(Some("limit=-2")).limit,-2);
        assert_eq!(select(Some("limit=0x2")).limit,2);
        assert_eq!(select(Some("limit=3junk")).limit,3);
        assert_eq!(select(Some("limit=no")).limit,0);
        let result=project(&select(Some("node=mac&limit=1")),vec![
          ("z-mac-1.json".into(),json!({"timestamp":"2026-01-01T02:00:00+02:00"})),
          ("a-mac-2.json".into(),json!({"timestamp":"2026-01-01T00:00:00Z","_sortTime":3})),
          ("ignored-linux-1.json".into(),json!({"timestamp":"2026-01-02T00:00:00Z"}))]);
        assert_eq!(result["total"],2);
        assert_eq!(result["results"][0]["_filename"],"a-mac-2.json");
        assert!(result["results"][0].get("_sortTime").is_none());
    }
}
