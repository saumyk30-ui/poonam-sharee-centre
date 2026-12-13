const categoryList = document.getElementById("categoryList");
const productList = document.getElementById("productList");

function escapeHTML(value) {
  const entities = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  };
  return String(value).replace(/[&<>"']/g, char => entities[char]);
}

function showCategories() {
  if (!categoryList || typeof categories === "undefined") return;

  categoryList.innerHTML = categories.map(category => `
    <article class="category-card">
      <h3>${escapeHTML(category.name)}</h3>
      <p>${escapeHTML(category.description)}</p>
    </article>
  `).join("");
}

async function showProducts() {
  if (!productList) return;
  try {
    const response = await fetch("/api/store/products", {credentials:"same-origin"});
    if (!response.ok) throw new Error("Catalogue unavailable");
    const products = await response.json();
    productList.innerHTML = products.length ? products.map(product => `
      <article class="product-card">
        ${product.image ? `<img src="/uploads/${String(product.image).split("/").map(encodeURIComponent).join("/")}" alt="${escapeHTML(product.name)}" loading="lazy">` : ""}
        <h3>${escapeHTML(product.name)}</h3><p>${escapeHTML(product.category)}</p>
        <p>${escapeHTML(product.description)}</p><p class="price">₹${Number(product.price||0).toLocaleString("en-IN")}</p>
        <small>${Number(product.stock)} in stock</small>
        <button type="button" class="primary-btn psc-add-cart" data-product-id="${Number(product.id)}" ${Number(product.stock)<=0?'disabled':''}>Add to Cart</button>
      </article>`).join("") : '<p class="empty-products">New collection coming soon. Contact us on WhatsApp for availability.</p>';
  } catch (error) { productList.innerHTML='<p>Product catalogue is temporarily unavailable. Please contact our store.</p>'; console.warn(error); }
}

const menuBtn = document.getElementById("menuBtn");
if (menuBtn) {
  menuBtn.addEventListener("click", () => {
    document.getElementById("navMenu")?.classList.toggle("open");
  });
}

/* HERO IMAGE SLIDER */
(function initHeroSlider() {
  const slides = Array.from(document.querySelectorAll(".hero-slide"));
  const dotsContainer = document.getElementById("slideDots");
  const nextButton = document.getElementById("nextSlide");
  const prevButton = document.getElementById("prevSlide");

  if (!slides.length) return;

  let currentSlide = 0;
  let timer = null;

  function showSlide(index) {
    currentSlide = (index + slides.length) % slides.length;

    slides.forEach((slide, i) => {
      slide.classList.toggle("active", i === currentSlide);
    });

    if (dotsContainer) {
      Array.from(dotsContainer.children).forEach((dot, i) => {
        dot.classList.toggle("active", i === currentSlide);
      });
    }
  }

  if (dotsContainer) {
    dotsContainer.innerHTML = "";

    slides.forEach((slide, index) => {
      const dot = document.createElement("button");
      dot.type = "button";
      dot.className = "slide-dot";
      dot.setAttribute("aria-label", "Show photo " + (index + 1));

      dot.addEventListener("click", () => {
        showSlide(index);
        restartTimer();
      });

      dotsContainer.appendChild(dot);
    });
  }

  function restartTimer() {
    clearInterval(timer);
    timer = setInterval(() => {
      showSlide(currentSlide + 1);
    }, 4000);
  }

  nextButton?.addEventListener("click", () => {
    showSlide(currentSlide + 1);
    restartTimer();
  });

  prevButton?.addEventListener("click", () => {
    showSlide(currentSlide - 1);
    restartTimer();
  });

  showSlide(0);
  restartTimer();
})();

showCategories();
showProducts();
