from flask import Flask, render_template, redirect, url_for, flash
from flask_wtf import FlaskForm
from wtforms import StringField, SelectField, IntegerField, SubmitField
from wtforms.validators import DataRequired, NumberRange
import requests

app = Flask(__name__)
app.config['SECRET_KEY'] = 'something-secret-change-later'

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class CVEForm(FlaskForm):
    keyword = StringField(
        "Product / Keyword",
        validators=[DataRequired(message="Please enter a product or keyword.")]
    )
    severity = SelectField(
        "Minimum Severity",
        choices=[
            ("ALL", "Any"),
            ("LOW", "Low"),
            ("MEDIUM", "Medium"),
            ("HIGH", "High"),
            ("CRITICAL", "Critical"),
        ],
        default="HIGH",
    )
    limit = IntegerField(
        "Max results",
        default=10,
        validators=[
            DataRequired(),
            NumberRange(min=1, max=50, message="Choose between 1 and 50 results.")
        ],
    )
    submit = SubmitField("Search Vulnerabilities")


def fetch_cves(keyword, severity, limit):
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": limit,
    }
    if severity != "ALL":
        params["cvssV3Severity"] = severity

    try:
        response = requests.get(NVD_URL, params=params, timeout=10)
        response.raise_for_status()
    except requests.RequestException:
        return None, "Error contacting NVD API. Please try again."

    try:
        data = response.json()
    except ValueError:
        return None, "Invalid JSON received from NVD."

    vulns = data.get("vulnerabilities", [])
    results = []

    for item in vulns:
        cve_data = item.get("cve", {})
        cve_id = cve_data.get("id", "Unknown ID")

        # Description
        descriptions = cve_data.get("descriptions", [])
        desc_text = "No description available."
        for desc in descriptions:
            if desc.get("lang") == "en":
                desc_text = desc.get("value", desc_text)
                break

        # Severity
        metrics = cve_data.get("metrics", {})
        severity_value = "N/A"
        for metric_type in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if metrics.get(metric_type):
                severity_value = metrics[metric_type][0]['cvssData'].get("baseSeverity", "N/A")
                break

        published = cve_data.get("published", "Unknown date")

        results.append({
            "id": cve_id,
            "description": desc_text,
            "severity": severity_value,
            "published": published
        })

    return results, None


@app.route("/", methods=["GET", "POST"])
def index():
    form = CVEForm()
    if form.validate_on_submit():
        keyword = form.keyword.data.strip()
        severity = form.severity.data
        limit = form.limit.data

        results, error = fetch_cves(keyword, severity, limit)
        if error:
            flash(error, "danger")
            return redirect(url_for("index"))

        return render_template(
            'results.html',
            keyword=keyword,
            severity=severity,
            limit=limit,
            results=results
        )

    return render_template("form.html", form=form)


if __name__ == "__main__":
    app.run(debug=True)
