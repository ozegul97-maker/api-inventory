document.querySelectorAll("form[data-autosubmit] select").forEach(function(s){
  s.addEventListener("change", function(){ s.form.submit(); });
});
document.querySelectorAll("form[data-confirm]").forEach(function(f){
  f.addEventListener("submit", function(e){ if(!window.confirm(f.dataset.confirm)) e.preventDefault(); });
});
