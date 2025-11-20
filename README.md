# VulnFinder – Interactive Flask Web Application

Name: Yashica Parashar (Yashi P. ) 

Live App: https://yashipara.pythonanywhere.com

# Project Overview
This is my first Flask web application. It takes user input from a form and uses it to search security vulnerabilities (CVEs). The app sends the input to the NVD API, which returns JSON data. The results are processed and shown on a separate results page.

Target users: people learning cybersecurity, students, and anyone who wants a simple way to look up vulnerabilities.

Goal: let users easily search CVEs by keyword, severity, and number of results.

# API Used
I used the NVD (National Vulnerability Database) API.

Documentation: https://nvd.nist.gov/developers/vulnerabilities  
Endpoint used: https://services.nvd.nist.gov/rest/json/cves/2.0

The API returns vulnerability data in JSON format, which my app filters and displays.
## How the App Works
The form includes:
- Product / Keyword  
- Minimum Severity  
- Max Results  

When the user submits the form:
1. Flask reads the input  
2. Sends it to the NVD API  
3. Gets JSON data back  
4. Extracts CVE ID, description, severity, and date  
5. Shows the results on the results page

# How to Run the App Locally
- Install required packages : pip install flask flask-wtf requests
- Run - python app.py
- Open this link in browser 
http://127.0.0.1:5000/

The full project is also uploaded on my GitHub:
https://github.com/YashiPr/vulnfinder_app



