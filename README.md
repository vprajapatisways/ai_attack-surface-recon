**Disclaimer:- This read me content is made up of github **


🧩 How the System Works (Step-by-Step Flow)
1️⃣ Upload Nmap XML
The user uploads an Nmap -oX output file.
scanner.py parses it safely and extracts hosts + services.


2️⃣ Build Defensive Graph
graph_builder.py converts parsed results into a multi-layer directed graph.


3️⃣ Run Visualization & Risk Analysis
attack_graph.py provides:
Top CVEs
Host risk ranking
Exposure paths
PyVis HTML visualizations


4️⃣ AI Analysis (Defensive Only)
ai_reasoner.py runs locally or via OpenAI:
Outputs:
Risk summary
Mitigation plan (immediate → long-term)
Detection recommendations
Hardening validation steps
Executive brief for leadership


5️⃣ Export Reports
Through the GUI:
Graph JSON
Graph HTML
AI analysis TXT

▶️ Running the GUI
Create virtual environment
python -m venv venv
source venv/bin/activate   # Linux/macOS
venv\Scripts\activate      # Windows

Install dependencies
pip install -r requirements.txt

Start the Streamlit app
streamlit run gui.py
