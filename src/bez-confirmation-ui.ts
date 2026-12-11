import { BEZ_DESKTOP_CONTRACT } from "./bez-desktop-contract.js";
/** Shared explicit confirmation for a typed, non-fatal availability warning. */
export const BEZ_CONFIRMATION_JS = String.raw`
const bezConfirmationRules = ${JSON.stringify(BEZ_DESKTOP_CONTRACT.confirmations)};
const bezConfirmationUi = ${JSON.stringify(BEZ_DESKTOP_CONTRACT.confirmationUi)};
async function bezConfirmWarning(data) {
  const dialog = document.createElement("dialog");
  dialog.style.cssText="max-width:min(460px,90vw);background:#191c27;color:#eef0f6;border:1px solid #b79b62;border-radius:16px;padding:24px";
  const title=document.createElement("h2");title.textContent=bezConfirmationUi.title;
  const message=document.createElement("p");message.textContent=data.error||"Доступность выбранного маршрута не подтверждена.";
  const form=document.createElement("form");form.method="dialog";form.style.cssText="display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end;margin-top:18px";
  for(const [value,label] of [["cancel",bezConfirmationUi.cancel],["continue",bezConfirmationUi.proceed]]){
    const button=document.createElement("button");button.type="submit";button.value=value;button.textContent=label;
    button.className=value==="continue"?"primary":"secondary";
    if(value==="cancel")button.autofocus=true;
    form.append(button);
  }
  dialog.append(title,message,form);document.body.append(dialog);
  try {
    const choice=await new Promise(resolve=>{
      dialog.addEventListener("close",()=>resolve(dialog.returnValue==="continue"),{once:true});
      dialog.showModal();
    });
    return choice;
  } finally { dialog.remove(); }
}
function bezConfirmable(path,body,response,data) {
  if(path!=="/api/v1/actions"||!body||body.confirmation||!data||response.status!==409||data.code!=="confirmation_required")return false;
  if (!Object.prototype.hasOwnProperty.call(bezConfirmationRules,data.confirmation)) return false;
  const rule=bezConfirmationRules[data.confirmation];
  return body.action===rule.action&&(rule.values===null||rule.values.includes(body.value));
}
`;
