(function(){
  const settingsKey="psc_home_settings";
  const defaults={
    eyebrow:"ELEGANCE FOR EVERY OCCASION",
    heading:"Style that makes\nevery moment special.",
    description:"Discover beautiful sarees, garments and fashion for the whole family.",
    buttonText:"Explore Collection"
  };

  let settings={};
  try{settings=JSON.parse(localStorage.getItem(settingsKey)||"{}");}catch(e){}
  const data={...defaults,...settings};

  ["eyebrow","heading","description","buttonText"].forEach(key=>{
    const el=document.getElementById(
      key==="eyebrow"?"heroEyebrow":
      key==="heading"?"heroTitle":
      key==="description"?"heroDescription":"heroButton"
    );
    if(!el)return;
    el.textContent=data[key];
    el.hidden=data["show_"+key]===false;
  });

  const button=document.getElementById("heroButton");
  if(button && data.buttonUrl)button.href=data.buttonUrl;

  // Read uploaded photos from IndexedDB; keep the existing slider structure.
  if("indexedDB" in window){
    const request=indexedDB.open("psc_site_db",1);
    request.onupgradeneeded=()=>{
      if(!request.result.objectStoreNames.contains("heroPhotos")){
        request.result.createObjectStore("heroPhotos");
      }
    };
    request.onsuccess=()=>{
      const db=request.result;
      if(!db.objectStoreNames.contains("heroPhotos"))return;
      const tx=db.transaction("heroPhotos","readonly");
      const store=tx.objectStore("heroPhotos");
      document.querySelectorAll(".hero-slide img").forEach((img,index)=>{
        const get=store.get(String(index));
        get.onsuccess=()=>{
          if(get.result)img.src=URL.createObjectURL(get.result);
        };
      });
    };
  }
})();
