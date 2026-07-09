import json
import os

categories = [
    {
        "prefix": "ID",
        "category": "Information Disclosure",
        "tool": "Gobuster",
        "methods": ["Directory Bruteforce", "Subdomain Enumeration", "Vhost Enumeration", "File Extension Search"],
        "threat": "Medium"
    },
    {
        "prefix": "BF",
        "category": "Brute Force",
        "tool": "Hydra",
        "methods": ["SSH Bruteforce", "FTP Bruteforce", "Web Login Bruteforce", "Database Bruteforce"],
        "threat": "High"
    },
    {
        "prefix": "SV",
        "category": "System Vulnerability",
        "tool": "Nmap",
        "methods": ["TCP SYN Scan", "UDP Scan", "Version Detection", "OS Detection"],
        "threat": "Low"
    },
    {
        "prefix": "EA",
        "category": "Exploit Attempt",
        "tool": "Metasploit",
        "methods": ["Reverse Shell payload", "Bind Shell payload", "Privilege Escalation", "Web App Exploit"],
        "threat": "Critical"
    },
    {
        "prefix": "NT",
        "category": "Normal Traffic",
        "tool": "Legitimate Client",
        "methods": ["Browser Navigation", "SSH Session", "FTP File Transfer", "ICMP Ping"],
        "threat": "Info"
    }
]

experiments = []
global_id = 1

for cat in categories:
    cat_id = 1
    for method in cat["methods"]:
        for rep in range(1, 6):
            exp_id = f"{cat['prefix']}-{cat_id:03d}"
            
            # The required fields
            experiment = {
                "Experiment_ID": exp_id,
                "Category": cat["category"],
                "Attack_Type": f"{cat['category']} - {method}",
                "Method": method,
                "Tool": cat["tool"],
                "Threat_Level": cat["threat"],
                "Description": f"Automated test for {method} using {cat['tool']} (Run {rep})",
                "Recommendation_ID": f"REC-{cat['prefix']}",
                "Expected_Result": "Attack Traffic" if cat["category"] != "Normal Traffic" else "Normal Traffic",
                "Repeat_Number": rep,
                "Expected_Detection": "True Positive" if cat["category"] != "Normal Traffic" else "True Negative",
                "Expected_Alert": "Alert Generated" if cat["category"] != "Normal Traffic" else "No Alert"
            }
            experiments.append(experiment)
            cat_id += 1
            global_id += 1

output_path = "d:/folderwildan/ProjectSkripsi/src/data/scenario_master.json"
with open(output_path, "w", encoding="utf-8") as f:
    json.dump(experiments, f, indent=4)

print(f"Generated {len(experiments)} experiments in {output_path}")
