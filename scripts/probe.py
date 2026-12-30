import sys
W,O=sys.argv[1:3]; B=W+'/rust/bez-autoheal/crates/'
r=lambda p:open(p,encoding='utf8').read()
api=r(B+'bez-agent/src/bin/bez_tray/win32.rs').replace('//! ','// ')
hint=r(B+'bez-agent/src/bin/bez_tray/windows_hint.rs').replace('//! ','// ').replace('use bez_platform','use crate::bez_platform')
hs=r(B+'bez-platform/src/ui/tray/hints.rs').replace('//! ','// ').replace('pub(super)','pub')
open(O,'w',encoding='utf8').write('#![allow(dead_code,non_snake_case)]\npub mod api{'+api.replace('#![allow(non_snake_case, dead_code)]','')+'}\nmod hint{'+hint+'}\nmod bez_platform{pub mod ui{pub mod tray{pub struct DesktopMenuNode{pub hint:Option<String>,pub x:u8}\npub mod hints{'+hs+'}}}}\n')
