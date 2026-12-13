(() => {
"use strict";
const $ = id => document.getElementById(id);
let csrf = "";
let archived = false;
let products = [];

async function getToken() {
  const r = await fetch("/api/auth/csrf", {credentials:"same-origin"});
  const d = await r.json();
  csrf = d.csrfToken || "";
}
async function api(url, options={}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) headers.set("Content-Type","application/json");
  if (!["GET","HEAD"].includes((options.method || "GET").toUpperCase())) headers.set("X-CSRF-Token",csrf);
  const r = await fetch(url,{...options,headers,credentials:"same-origin"});
  let d={}; try { d=await r.json(); } catch {}
  if (!r.ok) throw new Error(d.error || `Request failed (${r.status})`);
  return d;
}
function status(id,msg){ const el=$(id); if(el) el.textContent=msg || ""; }
function esc(v){return String(v ?? "").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function showGate(show){ $("pscAuthGate").style.setProperty("display",show?"flex":"none","important"); $("pscAccountBar").style.setProperty("display",show?"none":"flex","important"); }
function resetForm(){
  $("liveProductForm").reset();
  $("liveProductId").value="";
  $("productFormHeading").textContent="Add New Product";
  $("liveSaveProduct").textContent="Save Product";
}
async function loadProducts(){
  status("liveListStatus","Loading...");
  try{
    products=await api("/api/products"+(archived?"?archived=1":""));
    $("liveListHeading").textContent=archived?"Archived Products":"Your Products";
    $("liveShowArchived").textContent=archived?"Show Active":"Archived";
    const rows=$("liveProductRows");
    if(!products.length){rows.innerHTML='<tr><td colspan="6">No products found.</td></tr>';status("liveListStatus","");return;}
    rows.innerHTML=products.map(p=>{
      const image=p.image?`<img src="/uploads/${encodeURIComponent(p.image).replace(/%2F/g,"/")}" alt="" style="width:52px;height:52px;object-fit:cover;border-radius:6px">`:"?";
      const action=archived
        ? `<button type="button" data-restore="${p.id}">Restore</button>`
        : `<button type="button" data-edit="${p.id}">Edit</button> <button type="button" data-archive="${p.id}">Archive</button>`;
      return `<tr><td>${image}</td><td>${esc(p.name)}<br><small>${esc(p.code||"")}</small></td><td>${esc(p.category)}</td><td>${Number(p.price||0).toFixed(2)}</td><td>${Number(p.stock||0)}</td><td>${action}</td></tr>`;
    }).join("");
    status("liveListStatus","");
  }catch(e){status("liveListStatus",e.message);}
}
async function uploadPhoto(id,file){
  if(!file)return;
  const fd=new FormData();fd.append("file",file);fd.append("product_id",id);
  await api("/api/upload/product",{method:"POST",body:fd});
}
$("pscTogglePassword").addEventListener("click",()=>{
  const field=$("pscLoginPassword");
  const visible=field.type==="password";
  field.type=visible?"text":"password";
  $("pscTogglePassword").textContent=visible?"HIDE":"SHOW";
});
$("pscLoginForm").addEventListener("submit",async e=>{
  e.preventDefault();status("pscLoginStatus","Signing in...");
  try{
    await getToken();
    const d=await api("/api/auth/login",{method:"POST",body:JSON.stringify({
      login:$("pscLoginName").value.trim(),password:$("pscLoginPassword").value
    })});
    csrf=d.csrfToken || csrf; window.PSC_ROLE=d.role; window.PSC_LOGIN=d.login;
    $("pscLoginPassword").value="";
    $("pscSignedInAs").textContent=`Signed in: ${d.login} (${d.role})`;
    showGate(false);await loadProducts();
  }catch(err){status("pscLoginStatus",err.message);}
});
$("pscLogout").addEventListener("click",async()=>{
  try{await api("/api/auth/logout",{method:"POST",body:"{}"});}catch(e){}
  window.PSC_ROLE=null; window.PSC_LOGIN=null; showGate(true);status("pscLoginStatus","You have been signed out.");
});
$("pscPasswordForm").addEventListener("submit",async e=>{
  e.preventDefault();status("pscAccountStatus","Updating password...");
  try{
    await api("/api/auth/change-password",{method:"POST",body:JSON.stringify({
      currentPassword:$("pscCurrentPassword").value,
      newPassword:$("pscNewPassword").value
    })});
    $("pscCurrentPassword").value="";$("pscNewPassword").value="";
    status("pscAccountStatus","Password changed. Please log in again.");
    await api("/api/auth/logout",{method:"POST",body:"{}"});
    showGate(true);
  }catch(err){status("pscAccountStatus",err.message);}
});
$("liveProductForm").addEventListener("submit",async e=>{
  e.preventDefault();status("liveProductStatus","Saving product...");
  const id=$("liveProductId").value;
  const data={
    code:$("liveCode").value.trim(),name:$("liveName").value.trim(),
    category:$("liveCategory").value,description:$("liveDescription").value,
    price:Number($("livePrice").value),stock:Number($("liveStock").value)
  };
  try{
    let result;
    if(id){await api("/api/products/"+id,{method:"PUT",body:JSON.stringify(data)});result={id};}
    else result=await api("/api/products",{method:"POST",body:JSON.stringify(data)});
    const file=$("liveImage").files[0];
    if(file)await uploadPhoto(result.id,file);
    resetForm();status("liveProductStatus","Product saved successfully.");
    archived=false;await loadProducts();
  }catch(err){status("liveProductStatus",err.message);}
});
$("liveCancelEdit").addEventListener("click",resetForm);
$("liveRefreshProducts").addEventListener("click",loadProducts);
$("liveShowArchived").addEventListener("click",async()=>{archived=!archived;resetForm();await loadProducts();});
$("liveProductRows").addEventListener("click",async e=>{
  const edit=e.target.closest("[data-edit]");
  const archive=e.target.closest("[data-archive]");
  const restore=e.target.closest("[data-restore]");
  try{
    if(edit){
      const p=products.find(x=>x.id===Number(edit.dataset.edit));if(!p)return;
      $("liveProductId").value=p.id;$("liveName").value=p.name||"";
      $("liveCode").value=p.code||"";$("liveCategory").value=p.category||"";
      $("liveDescription").value=p.description||"";$("livePrice").value=p.price;
      $("liveStock").value=p.stock;$("productFormHeading").textContent="Edit Product";
      $("liveSaveProduct").textContent="Update Product";$("liveImage").value="";
      $("liveProductForm").scrollIntoView({behavior:"smooth",block:"start"});
    }else if(archive){
      if(!confirm("Archive this product? It will be hidden from the active product list."))return;
      await api("/api/products/"+archive.dataset.archive,{method:"DELETE",body:"{}"});
      await loadProducts();
    }else if(restore){
      await api("/api/products/"+restore.dataset.restore,{method:"PUT",body:JSON.stringify({active:1})});
      await loadProducts();
    }
  }catch(err){status("liveListStatus",err.message);}
});
(async()=>{
  try{
    await getToken();
    const me=await api("/api/auth/me");
    if(me.authenticated){
      csrf=me.csrfToken || csrf; window.PSC_ROLE=me.role; window.PSC_LOGIN=me.login;
      $("pscSignedInAs").textContent=`Signed in: ${me.login} (${me.role})`;
      showGate(false);
      await loadProducts();
    }else{
      showGate(true);
    }
  }catch(e){
    showGate(true);
    status("pscLoginStatus","Server connection error: "+e.message);
  }
})();
})();
