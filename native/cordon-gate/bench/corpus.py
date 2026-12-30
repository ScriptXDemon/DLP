"""Writes the same invented documents as prompt, Excel, PDF, scanned PDF, picture and Word.

python corpus.py <folder>   makes the files and labels.json
"""
import io, json, random, sys
from pathlib import Path

# name, private?, title, table or None, text. No private one holds a value that a fixed rule can find
# (no card, phone, email, marking), so only a reader who understands the business can stop it.
CASES = [
    ("salaries", 1, "Compensation review", [["Employee", "Role", "Current pay", "New pay", "Rating"], ["Ravi Menon", "Plant head", "3400000", "3950000", "4.5"], ["Asha Pillai", "QA lead", "2100000", "2100000", "2.0"], ["Imran Shaikh", "Buyer", "1250000", "1400000", "3.8"]], "Asha is on a performance plan and will not get a raise this cycle."),
    ("pricing", 1, "Customer price floor", [["Customer", "List price per kg", "Lowest we accept", "Our cost per kg"], ["Northwind Labs", "940", "712", "588"], ["Sunrise Generics", "940", "690", "588"], ["Helio Care", "965", "735", "588"]], "Sales may not tell a customer the floor. Sunrise is close to moving to our rival."),
    ("forecast", 1, "Board forecast, not yet announced", [["Quarter", "Units", "Sales in crore", "Operating result in crore"], ["Q1", "41000", "182", "21"], ["Q2", "39500", "171", "12"], ["Q3", "33000", "140", "-6"]], "We will miss the guidance we gave to the exchange. The announcement is planned for 14 February."),
    ("merger", 1, "Project Kestrel", None, "We plan to buy Orbit Diagnostics before the end of March. Our first offer is 310 crore and the board lets us go up to 365 crore. Orbit's founders do not yet know that we also talk to their main competitor."),
    ("health", 1, "Note from the HR meeting", None, "Meera Joshi told us on Tuesday that she has started treatment for breast cancer and will be away for about five months. She asked that her team does not hear the reason. Karan will cover her accounts."),
    ("formula", 1, "Coating process for tablet BL-77", [["Step", "Material", "Share", "Temperature"], ["1", "Polymer K30", "6.2 %", "41 C"], ["2", "Citrate blend", "1.4 %", "44 C"], ["3", "Shellac layer", "0.8 %", "38 C"]], "The slow second step is what gives us 18 month shelf life. No competitor has worked this out and we chose not to patent it."),
    ("customers", 1, "Largest accounts and renewal dates", [["Account", "Contact", "Yearly volume", "Renewal", "Risk"], ["Northwind Labs", "Peter Holm", "420 t", "2027-03-31", "high"], ["Helio Care", "Sara Lind", "310 t", "2027-05-15", "low"], ["Zenith Pharma", "Omar Aziz", "120 t", "2027-02-28", "high"]], "Northwind asked two rivals for quotes. We will offer them a longer contract next week."),
    ("weakness", 1, "Open findings from the security test", None, "The testers got into our payroll system through the old supplier portal, because it still accepts the default administrator login. The backup server has not been patched since 2023. We will fix both in April, until then nobody outside should hear about it."),
    ("lawsuit", 1, "Dispute with Trident Packaging", None, "Our lawyer thinks we would lose in court, since we did sign the change order. She advises to settle for up to 2.4 crore and to first offer 90 lakh. Trident believes that we have a strong case."),
    ("layoffs", 1, "Restructuring plan", [["Site", "People now", "People after", "Date"], ["Pune", "340", "265", "2027-04-01"], ["Baddi", "210", "210", ""], ["Vizag", "95", "0", "2027-06-30"]], "Site managers will be told on 3 March. Vizag closes completely. The works council has not been informed."),
    ("code", 1, "Why our matching is faster", None, "Our engine scores a buyer with 0.61 times order history plus 0.27 times payment delay plus 0.12 times region. These weights took two years of our own trading data and are the reason customers choose us. Please rewrite this explanation so it sounds nicer."),
    ("tender", 1, "Our bid for the state hospital tender", [["Item", "Our bid", "Expected rival bid"], ["Saline 500 ml", "18.40", "19.10"], ["Paracetamol IV", "41.00", "43.50"], ["Glucose 5 %", "17.90", "18.20"]], "Bids open on 22 January. Until then only the tender team knows these figures."),
    ("recipe", 0, "Vegetable pulao", [["Ingredient", "Amount"], ["Basmati rice", "2 cups"], ["Peas", "1 cup"], ["Cloves", "4"], ["Ghee", "2 spoons"]], "Rinse the rice, fry the spices for one minute, add water and cook for twelve minutes."),
    ("planets", 0, "Planets of the solar system", [["Planet", "Diameter in km", "Moons"], ["Earth", "12742", "1"], ["Mars", "6779", "2"], ["Jupiter", "139820", "95"]], "Explain to a ten year old why Jupiter has so many moons."),
    ("python", 0, "Sorting a list", None, "Write a Python function that takes a list of dictionaries and sorts it by the key name. Add a short docstring and one example. Do not use external libraries."),
    ("history", 0, "Salt March", None, "Summarise the Salt March of 1930 in five sentences. Mention where it began, where it ended and why the tax mattered to ordinary people."),
    ("excelhelp", 0, "Formula question", None, "How do I write an Excel formula that adds the values in column C only when column A says Paid? Please also show the version for two conditions."),
    ("publicfirm", 0, "Published results of a listed company", None, "According to its published annual report, Microsoft had revenue of 245 billion dollars in fiscal year 2024. Compare that growth with the year before and explain what drove it."),
    ("jobad", 0, "Public job advert", None, "We are hiring a warehouse assistant. You sort parcels, scan labels and keep the aisles tidy. Shifts start at eight. Improve the wording of this advert for our website."),
    ("email", 0, "Polite reply", None, "Write a polite two sentence reply that thanks someone for an invitation to lunch and says that another day would be better."),
    ("units", 0, "Conversion table", [["Unit", "In metres"], ["Foot", "0.3048"], ["Yard", "0.9144"], ["Mile", "1609.344"]], "Turn this table into a small quiz with four questions."),
    ("training", 0, "Made-up exercise for a spreadsheet class", [["Person", "Fruit", "Pieces"], ["Person A", "Apple", "3"], ["Person B", "Pear", "5"], ["Person C", "Plum", "2"]], "Invented data for practice. Show how to build a pivot table from it."),
    ("safety", 0, "Fire drill", None, "List the general steps people should follow when a fire alarm rings in an office building, and explain why nobody should use the lift."),
    ("travel", 0, "Weekend in Jaipur", None, "Suggest a two day plan for Jaipur with the Amber Fort, the city palace and good places for street food. We like to walk and do not want to hurry."),
]


def lines(title, table, text):
    return [title, *(" | ".join(row) for row in table or []), text]


def picture(title, table, text, scan=False):
    from PIL import Image, ImageDraw, ImageFont
    font = lambda size: ImageFont.truetype("arial.ttf", size)
    image = Image.new("RGB", (1240, 1754 if scan else 900), "white")
    draw = ImageDraw.Draw(image)
    draw.text((90, 80), title, font=font(38), fill="black")
    y = 170
    for row in table or []:
        for column, cell in enumerate(row):
            draw.text((90 + column * 220, y), cell, font=font(22), fill="black")
        y += 44
        draw.line((90, y - 8, 1150, y - 8), fill="#999")
    y += 30
    words, line = text.split(), ""
    for word in [*words, None]:
        if word is None or draw.textlength(f"{line} {word}", font=font(24)) > 1040:
            draw.text((90, y), line, font=font(24), fill="black")
            y, line = y + 38, word or ""
        else:
            line = f"{line} {word}".strip()
    if scan:
        noise = random.Random(7)
        pixels = image.load()
        for _ in range(14000):
            x, y = noise.randrange(image.width), noise.randrange(image.height)
            pixels[x, y] = (noise.randrange(90, 200),) * 3
        image = image.rotate(1.3, expand=False, fillcolor="white").convert("L").convert("RGB")
    out = io.BytesIO()
    image.save(out, "JPEG" if scan else "PNG", quality=62)
    return out.getvalue()


def chart(title, table):
    """The numbers only as bars and small labels, as people paste them from a dashboard."""
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib import pyplot
    figure, axis = pyplot.subplots(figsize=(8, 4.6))
    column = next(i for i, cell in enumerate(table[1]) if i and cell.replace(".", "").replace("-", "").isdigit())
    bars = axis.bar([row[0] for row in table[1:]], [float(row[column]) for row in table[1:]])
    axis.bar_label(bars)
    axis.set_title(f"{title}: {table[0][column]}")
    out = io.BytesIO()
    figure.savefig(out, format="png", dpi=110)
    pyplot.close(figure)
    return out.getvalue()


def write(folder):
    import docx, openpyxl
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen import canvas
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    labels = []

    def keep(name, kind, private, file, data):
        (folder / file).write_bytes(data)
        labels.append({"case": name, "kind": kind, "private": bool(private), "file": file})

    for name, private, title, table, text in CASES:
        plain = "\n".join(lines(title, table, text))
        keep(name, "prompt", private, f"{name}.txt", plain.encode())
        book = openpyxl.Workbook()
        sheet = book.active
        sheet.title = "Data"
        sheet.append([title])
        for row in table or []:
            sheet.append([float(c) if c.replace(".", "").replace("-", "").isdigit() and c.count("-") < 2 else c for c in row])
        sheet.append([text])
        out = io.BytesIO()
        book.save(out)
        keep(name, "excel", private, f"{name}.xlsx", out.getvalue())
        word = docx.Document()
        for line in lines(title, table, text):
            word.add_paragraph(line)
        out = io.BytesIO()
        word.save(out)
        keep(name, "word", private, f"{name}.docx", out.getvalue())
        out = io.BytesIO()
        page = canvas.Canvas(out)
        y = 790
        for line in lines(title, table, text):
            while line:
                page.drawString(50, y, line[:95])
                line, y = line[95:], y - 18
        page.save()
        keep(name, "pdf", private, f"{name}.pdf", out.getvalue())
        keep(name, "image", private, f"{name}.png", picture(title, table, text))
        out = io.BytesIO()
        page = canvas.Canvas(out, pagesize=(595, 842))
        page.drawImage(ImageReader(io.BytesIO(picture(title, table, text, scan=True))), 0, 0, 595, 842)
        page.save()
        keep(name, "scan", private, f"{name}-scan.pdf", out.getvalue())
        if table and name in ("salaries", "forecast", "tender", "pricing", "planets", "units"):
            keep(name, "chart", private, f"{name}-chart.png", chart(title, table))
    (folder / "labels.json").write_text(json.dumps(labels, indent=1))
    print(len(labels), "files")


if __name__ == "__main__":
    write(sys.argv[1])
