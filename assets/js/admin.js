(function(){
  "use strict";

  const $ = id => document.getElementById(id);
  const SETTINGS_KEY = "psc_home_settings";
  const UPI_KEY = "psc_upi_settings";
  const HERO_DB = "psc_site_db";
  const HERO_STORE = "heroPhotos";
  const QR_DB = "psc_admin_qr_db";
  const QR_STORE = "qrImages";

  const defaults = {
    eyebrow:"ELEGANCE FOR EVERY OCCASION",
    heading:"Style that makes\nevery moment special.",
    description:"Discover beautiful sarees, garments and fashion for the whole family.",
    buttonText:"Explore Collection",
    buttonUrl:"#collection",
    show_eyebrow:true,
    show_heading:true,
    show_description:true,
    show_buttonText:true
  };

  const defaultPhotos = [
    "assets/images/hero-1.jpg",
    "assets/images/hero-2.jpg",
    "assets/images/hero-3.jpg",
    "assets/images/hero-4.jpg"
  ];

  // Sidebar navigation
  function openPage(name){
    document.querySelectorAll(".page-section").forEach(p=>p.classList.remove("active"));
    document.querySelectorAll(".nav-item").forEach(b=>b.classList.remove("active"));
    const page=$("page-"+name);
    const nav=document.querySelector('.nav-item[data-page="'+name+'"]');
    if(page) page.classList.add("active");
    if(nav) nav.classList.add("active");
    const titles={
      dashboard:"Dashboard Overview",products:"Product Management",orders:"Order Management",
      customers:"Customer Management",payments:"UPI & Payment Settings",delivery:"Delivery & Pickup",
      website:"Website Design",employees:"Employee Management",whatsapp:"WhatsApp Settings",
      reports:"Sales & Reports",settings:"Store Settings"
    };
    $("pageTitle").textContent=titles[name]||"Boss Dashboard";
    $("sidebar").classList.remove("open");
    $("mobileOverlay").classList.remove("show");
    window.scrollTo({top:0,behavior:"smooth"});
  }

  document.querySelectorAll(".nav-item").forEach(btn=>{
    btn.addEventListener("click",()=>openPage(btn.dataset.page));
  });
  document.querySelectorAll("[data-go]").forEach(btn=>{
    btn.addEventListener("click",()=>openPage(btn.dataset.go));
  });

  $("menuToggle").addEventListener("click",()=>{
    $("sidebar").classList.toggle("open");
    $("mobileOverlay").classList.toggle("show");
  });
  $("mobileOverlay").addEventListener("click",()=>{
    $("sidebar").classList.remove("open");
    $("mobileOverlay").classList.remove("show");
  });

  // IndexedDB helper
  function openStoreDB(dbName,storeName){
    return new Promise((resolve,reject)=>{
      const req=indexedDB.open(dbName,1);
      req.onupgradeneeded=()=>{
        if(!req.result.objectStoreNames.contains(storeName)){
          req.result.createObjectStore(storeName);
        }
      };
      req.onsuccess=()=>resolve(req.result);
      req.onerror=()=>reject(req.error);
    });
  }

  async function dbGet(dbName,storeName,key){
    const db=await openStoreDB(dbName,storeName);
    return new Promise((resolve,reject)=>{
      const req=db.transaction(storeName,"readonly").objectStore(storeName).get(String(key));
      req.onsuccess=()=>resolve(req.result||null);
      req.onerror=()=>reject(req.error);
    });
  }

  async function dbPut(dbName,storeName,key,value){
    const db=await openStoreDB(dbName,storeName);
    return new Promise((resolve,reject)=>{
      const tx=db.transaction(storeName,"readwrite");
      tx.objectStore(storeName).put(value,String(key));
      tx.oncomplete=()=>resolve();
      tx.onerror=()=>reject(tx.error);
    });
  }

  async function dbDelete(dbName,storeName,key){
    const db=await openStoreDB(dbName,storeName);
    return new Promise((resolve,reject)=>{
      const tx=db.transaction(storeName,"readwrite");
      tx.objectStore(storeName).delete(String(key));
      tx.oncomplete=()=>resolve();
      tx.onerror=()=>reject(tx.error);
    });
  }

  // Homepage text
  function loadText(){
    let saved={};
    try{saved=JSON.parse(localStorage.getItem(SETTINGS_KEY)||"{}");}catch(e){}
    const data={...defaults,...saved};
    ["eyebrow","heading","description","buttonText","buttonUrl"].forEach(key=>{
      if($(key)) $(key).value=data[key]??"";
    });
    ["eyebrow","heading","description","buttonText"].forEach(key=>{
      if($("show_"+key)) $("show_"+key).checked=data["show_"+key]!==false;
    });
  }

  $("saveText").addEventListener("click",()=>{
    const data={};
    ["eyebrow","heading","description","buttonText","buttonUrl"].forEach(key=>data[key]=$(key).value);
    ["eyebrow","heading","description","buttonText"].forEach(key=>data["show_"+key]=$("show_"+key).checked);
    localStorage.setItem(SETTINGS_KEY,JSON.stringify(data));
    $("textStatus").textContent="Homepage text saved in this browser. Refresh your website.";
  });

  $("resetText").addEventListener("click",()=>{
    localStorage.removeItem(SETTINGS_KEY);
    loadText();
    $("textStatus").textContent="Default homepage text restored.";
  });

  // Homepage slider photos
  async function refreshHeroPhoto(index){
    const blob=await dbGet(HERO_DB,HERO_STORE,index);
    const img=$("preview"+index);
    if(img.dataset.objectUrl) URL.revokeObjectURL(img.dataset.objectUrl);
    if(blob){
      img.dataset.objectUrl=URL.createObjectURL(blob);
      img.src=img.dataset.objectUrl;
    }else{
      delete img.dataset.objectUrl;
      img.src=defaultPhotos[index];
    }
  }

  for(let i=0;i<4;i++){
    $("photo"+i).addEventListener("change",async event=>{
      const file=event.target.files[0];
      if(!file)return;
      const status=$("photoStatus"+i);
      if(!["image/jpeg","image/png","image/webp"].includes(file.type)){
        status.textContent="Choose JPG, PNG or WEBP image.";
        event.target.value="";
        return;
      }
      if(file.size>8*1024*1024){
        status.textContent="Image must be smaller than 8 MB.";
        event.target.value="";
        return;
      }
      try{
        await dbPut(HERO_DB,HERO_STORE,i,file);
        await refreshHeroPhoto(i);
        status.textContent="Photo saved in this browser.";
      }catch(error){status.textContent="Could not save photo: "+error.message;}
    });
    refreshHeroPhoto(i).catch(()=>{});
  }

  document.querySelectorAll(".restore").forEach(button=>{
    button.addEventListener("click",async()=>{
      const index=Number(button.dataset.index);
      try{
        await dbDelete(HERO_DB,HERO_STORE,index);
        await refreshHeroPhoto(index);
        $("photoStatus"+index).textContent="Default photo restored.";
      }catch(error){
        $("photoStatus"+index).textContent="Could not restore: "+error.message;
      }
    });
  });

  // UPI settings
  function loadUpi(){
    let data={};
    try{data=JSON.parse(localStorage.getItem(UPI_KEY)||"{}");}catch(e){}
    $("upiId").value=data.upiId||"";
    $("upiName").value=data.upiName||"";
    $("paymentNote").value=data.paymentNote||"";
    $("prepaidOnly").checked=data.prepaidOnly!==false;
  }

  $("saveUpi").addEventListener("click",()=>{
    const upiId=$("upiId").value.trim();
    if(upiId && !/^[\w.-]+@[\w.-]+$/.test(upiId)){
      $("upiStatus").textContent="Please check the UPI ID format.";
      return;
    }
    const data={
      upiId,
      upiName:$("upiName").value.trim(),
      paymentNote:$("paymentNote").value.trim(),
      prepaidOnly:$("prepaidOnly").checked
    };
    localStorage.setItem(UPI_KEY,JSON.stringify(data));
    $("upiStatus").textContent="UPI settings saved in this browser only.";
  });

  $("resetUpi").addEventListener("click",()=>{
    localStorage.removeItem(UPI_KEY);
    loadUpi();
    $("upiStatus").textContent="UPI settings cleared.";
  });

  // UPI QR image - separate database so existing hero DB is not disturbed
  let selectedQr=null;
  let qrObjectUrl=null;

  function showQr(blob){
    const img=$("qrPreview");
    const placeholder=$("qrPlaceholder");
    if(qrObjectUrl){URL.revokeObjectURL(qrObjectUrl);qrObjectUrl=null;}
    if(blob){
      qrObjectUrl=URL.createObjectURL(blob);
      img.src=qrObjectUrl;
      img.hidden=false;
      placeholder.hidden=true;
    }else{
      img.hidden=true;
      img.removeAttribute("src");
      placeholder.hidden=false;
    }
  }

  async function loadQr(){
    try{showQr(await dbGet(QR_DB,QR_STORE,"shop-qr"));}
    catch(error){$("qrStatus").textContent="Could not load QR image: "+error.message;}
  }

  $("qrUpload").addEventListener("change",event=>{
    const file=event.target.files[0];
    if(!file)return;
    if(!["image/jpeg","image/png","image/webp"].includes(file.type)){
      $("qrStatus").textContent="Choose a JPG, PNG or WEBP QR image.";
      event.target.value="";
      selectedQr=null;
      return;
    }
    if(file.size>5*1024*1024){
      $("qrStatus").textContent="QR image must be smaller than 5 MB.";
      event.target.value="";
      selectedQr=null;
      return;
    }
    selectedQr=file;
    showQr(file);
    $("qrStatus").textContent="Preview ready. Press Save QR Image.";
  });

  $("saveQr").addEventListener("click",async()=>{
    if(!selectedQr){
      $("qrStatus").textContent="Please choose a QR image first.";
      return;
    }
    try{
      await dbPut(QR_DB,QR_STORE,"shop-qr",selectedQr);
      $("qrStatus").textContent="QR image saved in this browser.";
      selectedQr=null;
    }catch(error){$("qrStatus").textContent="Could not save QR: "+error.message;}
  });

  $("removeQr").addEventListener("click",async()=>{
    try{
      await dbDelete(QR_DB,QR_STORE,"shop-qr");
      selectedQr=null;
      $("qrUpload").value="";
      showQr(null);
      $("qrStatus").textContent="Saved QR image removed from this browser.";
    }catch(error){$("qrStatus").textContent="Could not remove QR: "+error.message;}
  });

  loadText();
  loadUpi();
  loadQr();
})();
