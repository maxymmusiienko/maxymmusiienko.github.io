// 1. Застосовуємо тему миттєво до рендеру
function applyHackerTheme(isDark) {
    document.documentElement.classList.toggle("hacker-dark", isDark);
    document.documentElement.classList.toggle("dark", isDark);
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    if (document.body) {
        document.body.classList.toggle("dark", isDark);
    }
}

(function initHackerTheme() {
    const saved = localStorage.getItem("pref-theme");
    applyHackerTheme(saved !== "light");
})();

document.addEventListener("DOMContentLoaded", () => {
    const saved = localStorage.getItem("pref-theme");
    applyHackerTheme(saved !== "light");
});

// 2. Перехоплюємо клік по кнопці у фазі capture (не залежить від порядку завантаження скриптів)
document.addEventListener("click", (e) => {
    const btn = e.target.closest("#theme-toggle");
    if (!btn) return;

    e.preventDefault();
    e.stopImmediatePropagation();

    const nowDark = !document.documentElement.classList.contains("hacker-dark");
    applyHackerTheme(nowDark);
    localStorage.setItem("pref-theme", nowDark ? "dark" : "light");
}, true);

document.addEventListener("DOMContentLoaded", () => {
    const FLAGS = [
        "mksshk{w3lc0me_t0_my_cr4pt0bl0g}",
        "mksshk{n3v3r_r0ll_y0ur_0wn_crypt0}",
        "mksshk{lll_1s_m4g1c_f0r_l4tt1c3s}",
        "mksshk{f4lc0n_p0st_qu4ntum_s1gn}",
        "mksshk{gpv_d1scr3t3_g4uss14n_tr4pd00r}",
        "mksshk{mt19937_1s_n0t_csprng}",
        "mksshk{s33_th3_h1dd3n_l4tt1c3}",
        "mksshk{sh0rt_v3ct0rs_br34k_sch3m3s}",
        "mksshk{sm4ll_exp0n3nt_n0_m0dul0}",
        "mksshk{knu_x_univaq_r34lm4ths}",
        "mksshk{fft_0r_ntt}"
    ];

    const CIPHER_CHARS = "0123456789abcdefABCDEF+/=^~#%";

    function randomCipher(len) {
        let out = "";
        for (let i = 0; i < len; i++) {
            out += CIPHER_CHARS[Math.floor(Math.random() * CIPHER_CHARS.length)];
        }
        return out;
    }

    function createPanel(side) {
        const panel = document.createElement("div");
        panel.className = `crypto-side-panel ${side}`;

        const rowsCount = 12;
        for (let i = 0; i < rowsCount; i++) {
            const flag = FLAGS[(i + (side === "right" ? 5 : 0)) % FLAGS.length];
            const row = document.createElement("div");
            row.className = `crypto-stream-row ${side === "left" ? "move-left" : "move-right"}`;

            const duration = 18 + (i % 5) * 4 + Math.random() * 4;
            const delay = -Math.random() * duration;
            row.style.setProperty("--dur", `${duration.toFixed(1)}s`);
            row.style.animationDelay = `${delay.toFixed(1)}s`;

            row.textContent = randomCipher(flag.length + 6);

            let animFrame = null;

            setInterval(() => {
                if (!row.matches(":hover")) {
                    row.textContent = randomCipher(flag.length + 6);
                }
            }, 900 + (i % 4) * 300);

            row.addEventListener("mouseenter", () => {
                clearInterval(animFrame);
                let iteration = 0;
                animFrame = setInterval(() => {
                    row.textContent = flag
                        .split("")
                        .map((char, idx) => {
                            if (idx < iteration) return flag[idx];
                            return CIPHER_CHARS[Math.floor(Math.random() * CIPHER_CHARS.length)];
                        })
                        .join("");

                    if (iteration >= flag.length) {
                        clearInterval(animFrame);
                    }
                    iteration += 1.2;
                }, 22);
            });

            row.addEventListener("mouseleave", () => {
                clearInterval(animFrame);
                row.textContent = randomCipher(flag.length + 6);
            });

            panel.appendChild(row);
        }

        document.body.appendChild(panel);
    }

    createPanel("left");
    createPanel("right");
});
