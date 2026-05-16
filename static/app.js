const analyzeBtn =
document.getElementById("analyzeBtn");

analyzeBtn.addEventListener(
    "click",
    async () => {

        const email =
        document
        .getElementById(
            "emailInput"
        )
        .value
        .trim();

        if(!email){
            alert(
                "Please paste an email."
            );
            return;
        }

        analyzeBtn.innerHTML =
        "Analyzing...";

        analyzeBtn.style.opacity =
        "0.7";

        analyzeBtn.style.cursor =
        "wait";

        analyzeBtn.disabled = true;

        try{

            const response =
            await fetch("/predict", {

                method:"POST",

                headers:{
                    "Content-Type":
                    "application/json"
                },

                body:JSON.stringify({
                    email
                })
            });

            const data =
            await response.json();

            if(data.error){
                alert(data.error);
                return;
            }

            let resultCard =
            document.getElementById(
                "resultCard"
            );

            if(!resultCard){

                resultCard =
                document.createElement(
                    "div"
                );

                resultCard.id =
                "resultCard";

                resultCard.className =
                "glass-card";

                document
                .querySelector(
                    ".detector-section"
                )
                .appendChild(
                    resultCard
                );
            }

            const color =
            data.type ===
            "phishing"
            ? "#dc2626"
            : "#16a34a";

            resultCard.innerHTML = `
                <div style="
                    margin-top:40px;
                ">

                <div style="
                    display:flex;
                    justify-content:
                    space-between;
                    align-items:center;
                    margin-bottom:20px;
                ">

                <h2 style="
                    color:${color};
                    font-size:52px;
                    font-weight:800;
                    letter-spacing:-1px;
                ">
                    ${data.verdict}
                </h2>

                <span style="
                    color:#94a3b8;
                    font-size:18px;
                ">
                    ${data.confidence}%
                    confidence
                </span>

                </div>

                <div style="
                    width:100%;
                    height:12px;
                    background:#1e293b;
                    border-radius:999px;
                    overflow:hidden;
                    margin-bottom:30px;
                ">

                <div style="
                    width:${data.confidence}%;
                    height:100%;
                    background:${color};
                    transition:1s ease;
                "></div>

                </div>

                <h3 style="
                    margin-bottom:20px;
                ">
                    Threat Indicators
                </h3>

                <div style="
                    display:grid;
                    grid-template-columns:
                    repeat(auto-fit,
                    minmax(220px,1fr));
                    gap:18px;
                ">

                ${data.indicators.map(
                    item => `
                    <div style="
                        background:
                        rgba(255,255,255,.04);

                        border:
                        1px solid
                        rgba(255,255,255,.06);

                        padding:20px;
                        border-radius:20px;
                    ">

                    <h4>
                        ${item.name}
                    </h4>

                    <p style="
                        margin-top:10px;
                        font-size:24px;
                        font-weight:700;
                    ">
                        ${item.value}
                    </p>

                    <span style="
                        color:
                        ${
                            item.flagged
                            ? "#dc2626"
                            : "#16a34a"
                        };
                    ">
                        ${
                            item.flagged
                            ? "Flagged"
                            : "Safe"
                        }
                    </span>

                    </div>
                `).join("")}

                </div>

                <div style="
                    margin-top:40px;
                ">
                    <h3>
                        URLs Found
                    </h3>

                    <pre style="
                        margin-top:18px;
                        background:#0f172a;
                        padding:20px;
                        border-radius:18px;
                        overflow:auto;
                    ">
${
data.urls.length
? data.urls.join("\n")
: "No URLs detected"
}
                    </pre>
                </div>
            `;

            resultCard.scrollIntoView({
                behavior:"smooth"
            });

        }

        catch(error){
            console.error(error);

            alert(
                "Something went wrong."
            );
        }

        analyzeBtn.innerHTML =
        "Analyze Email";

        analyzeBtn.style.opacity =
        "1";

        analyzeBtn.style.cursor =
        "pointer";

        analyzeBtn.disabled =
        false;
    }
);