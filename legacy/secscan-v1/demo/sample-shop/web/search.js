// 취약: URL 파라미터를 innerHTML로 출력 (CWE-79)
function showKeyword() {
  const q = new URLSearchParams(location.search).get("q");
  document.getElementById("result").innerHTML = "검색어: " + q;
}

// 안전
function showKeywordSafe() {
  const q = new URLSearchParams(location.search).get("q");
  document.getElementById("result").textContent = "검색어: " + q;
}
