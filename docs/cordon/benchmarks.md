# How many people can one Qwen server check?

Measured on 31 December 2026, 01:05 to 03:36, on the farm and on this laptop, with Cordon 0.1.20 unless a section says otherwise. All texts were invented. Sections 9 to 16 were measured later the same day with 0.1.22 to 0.1.27, section 17 on 2 January 2027 with 0.1.28.

## The short answer

- **One farm box serves 200 to 300 people in a very busy hour, with some long waits.** Half the prompts are done in 0.3 to 1.5 seconds. Over two hours with 200 people, 1 prompt in 20 waited 7 to 20 seconds or longer (section 12). At 400 people it is overloaded.
- **For 300 employees, run two boxes.** The second keeps people working when one stops, because Cordon sends nothing while no model answers.
- **If all 300 press send in the same second,** one box needs 72 seconds for everybody, two need 34, four need 16.
- **An overloaded server makes people wait. It does not let anything through.** No check failed in this test, even at 400 people on one box.
- **Qwen is what finds business secrets.** Fixed rules alone found 1 of 96. With Qwen all 96 were stopped.
- **Very large files work but take time:** 8 seconds for a PDF of 200 pages, about half a minute for an Excel of 100,000 rows or a scan of 60 pages, and a minute for a CSV of 200,000 rows.

A farm box here is one RTX 4500 Ada (24 GB) with Qwen4-35B-A3B on Basalt 0.11, text only, 8 requests at a time.

## 1. A simulated office

Each person starts 20 checks an hour at random moments. Published studies give 6.5 prompts a day for an average user and about 20 on a busy day, so 20 an hour is a very busy hour. The mix is 77 % typed prompts, 16 % documents of 12,000 characters and 7 % files of 120,000 characters. Up to one in ten holds something private.

| Boxes | People | Prompt: half done in | Prompt: 95 % done in | Large file: half done in | Failed |
|---|---|---|---|---|---|
| 1 | 200 | 1.0 s | 4.2 s | 8.4 s | 0 of 194 |
| 1 | **300** | **1.5 s** | **6.4 s** | **11 s** | 0 of 283 |
| 1 | 400 | 25 s | 130 s | 193 s | 0 of 384 |
| 2 | 300 | 0.4 s | 1.9 s | 3.7 s | 0 of 283 |
| 2 | **500** | **1.2 s** | **6.6 s** | **11 s** | 0 of 465 |
| 2 | 600 | 10 s | 41 s | 65 s | 0 of 634 |
| 4 | 1,000 | 2.7 s | 22 s | 32 s | 0 of 837 |

Every check went through a real Cordon gate, so the second look at cleaned text and the second tries at a busy server are included. Each row is one run of 2.5 to 3 minutes; section 12 shows longer waits over two hours. Four boxes with 1,000 people are at their limit.

**Rule of thumb:** one box for each 250 people, plus one spare. That is about 5,000 checks an hour for each box.

**Coding tools need more.** Inside Cordon, everything a coding tool reads is checked too, so one programmer can cause as many checks as many office workers. See section 10.

## 2. Everybody at once

300 people send an ordinary prompt in the same second. Sent straight to the model, without the gate, before version 0.1.20.

| Boxes | Half are done in | All are done in | Failed |
|---|---|---|---|
| 1 | 43 s | 72 s | 0 |
| 2 | 20 s | 34 s | 0 |
| 4 | 8 s | 16 s | 0 |

Without any second try, 203 of 300 failed on one box, because the engine refuses work when it is full. Cordon 0.1.20 waits a moment and tries again, up to six times.

## 3. Worst case

Requests in which half of the text is private, so the model has a lot to write. Also sent straight to the model. One box finishes about 2 a second, no matter how many wait. With 8 at once half are done in 2.3 s; with 64 at once, in 34 s.

## 4. What it finds

One case at a time, with Qwen on one farm box.

| Kind | Private ones stopped | Harmless ones stopped by mistake | Typical time |
|---|---|---|---|
| Typed prompt | 12 of 12 | 1 of 12 | 1.0 s |
| Excel | 12 of 12 | 1 of 12 | 1.0 s |
| Word | 12 of 12 | 1 of 12 | 1.3 s |
| PDF | 12 of 12 | 1 of 12 | 0.6 s |
| Picture | 12 of 12 | 1 of 12 | 1.2 s |
| Scanned PDF | 12 of 12 | 1 of 12 | 1.6 s |
| Chart | 4 of 4 | 0 of 2 | 1.0 s |
| Hard prompts | 20 of 20 | 0 of 20 | 0.6 s |

- The hard prompts include Hindi, Hinglish, German, secrets said in passing, and texts that order the checker to answer "nothing found".
- All six mistakes are one text, the published revenue of Microsoft, in six formats. A fixed rule stops it, not Qwen.
- Version 0.1.19 was faster, 0.5 s for a prompt. We did not look for the cause. Probably it is partly that 0.1.20 checks the cleaned text again before it offers it.
- We wrote these cases ourselves, 64 different ones. A perfect score here does **not** mean that nothing gets through in real life. Test with your own documents before you rely on it.

## 5. Very large files

One private passage is hidden in a large harmless file. Three farm boxes shared the work, one file at a time.

| File | Size | Private passage found | Time | Harmless version |
|---|---|---|---|---|
| Text | 100 KB | yes | 2.1 s | passed |
| Text | 810 KB | yes | 17 s | passed |
| CSV, 20,000 rows | 0.7 MB | yes | 45 s | passed |
| CSV, 200,000 rows | 7 MB | yes | 63 s | passed |
| Excel, 5,000 rows, secret on the second sheet | 0.1 MB | yes | 7 s | **stopped** |
| Excel, 100,000 rows, secret on the second sheet | 2 MB | yes | 29 s | **stopped** |
| PDF, 200 pages | 0.3 MB | yes | 8 s | passed |
| Scan, 10 pages | 1.3 MB | yes | 8 s | passed |
| Scan, 60 pages | 1.4 MB | yes | 25 s | passed |
| Zip with 100 Word files | 3.4 MB | yes | 5 s | passed |

- We tried 15 files. The secret was found in all 15, and 13 harmless versions passed.
- The two that were stopped are a warehouse list with items, quantities and shelves. Qwen called it internal stock data. Many companies would agree. One that does not can say so in the instructions.
- **Tables over about 900,000 characters are sampled, not read in full.** Cordon shows Qwen 80 pieces: the start of each sheet (up to 40) and places spread over the rest. The fixed rules still read every row. Plain text that long is refused instead, unless the company allows a sample (section 17).
- **From version 0.1.22, Qwen also gets the rows with the most unusual words.** We hid one private row among 200,000. Version 0.1.21 missed all three rows we tried. Version 0.1.22 stopped a remark about a takeover and a person's salary, and still missed a short code name ("Falcon launch moved to 9 June"). It took 73 s instead of 69 s on one farm box. A private row made of ordinary words and numbers can still get past Qwen.

## 6. Cordon itself, without the model

The check is written in Rust. Fixed rules only, on this laptop.

| | |
|---|---|
| Plain text | 45 MB a second; 30 MB in 0.67 s, measured while a build was running |
| 300 at once | half done in 24 ms, 95 % in 51 ms, 3,189 checks a second |
| Excel with 100,000 rows | 0.4 s |
| PDF with 200 pages | 0.1 s |
| Scan with 10 pages | 4.5 s |
| Memory | 23 MB at the start, 118 MB at most with text and tables, about 1 GB for a moment with long scans |

So for text, nearly all of the wait comes from the model. For a scan, reading the pages takes most of the time.

## 7. Against what others publish

No vendor we found publishes a test that others can repeat, so this compares our measurement with their claims.

| | Speed | Accuracy |
|---|---|---|
| Harmonic | claims about 200 ms | claims 96 %, no method given |
| Nightfall | claims under 10 s for 95 % of large files | claims up to 95 % |
| WitnessAI | none found | claims 99.3 %, no method given |
| Cordon with one farm box | 1.0 s for a prompt when idle, 1.5 s with 300 people | 96 of 96 private and 88 of 94 harmless ones right, on our own small test |

When a check is late or fails, Palo Alto and Chrome Enterprise let the data go by default. Cordon holds it back.

## 8. Hardware for a company

| People | Farm-type boxes, one spare included | Basis |
|---|---|---|
| up to 250 | 2 | measured |
| 300 | 2 | measured |
| 500 | 3 | two measured, plus a spare |
| 1,000 | 5 | four measured and at their limit, plus a spare |
| 2,000 | 9 | calculated |

One server card such as the RTX PRO 6000 (96 GB) reads about 30,000 tokens a second in published tests. In our earlier runs a farm box read about 4,300 a second with 300 people, and four together about 20,000 at their limit. One such card may therefore do the work of several farm boxes. We have not tested one.

## 9. When Qwen sees the pictures

One farm box, with pictures switched on in the engine and in the policy.

| | Pictures off | Pictures on |
|---|---|---|
| Private pictures that text recognition can hardly read (sideways, faint, busy background) | 3 of 16 stopped | 16 of 16 stopped |
| Harmless ones stopped by mistake | 1 of 16 | 1 of 16 |
| The cases of section 4 | 96 of 96, 6 of 94 by mistake | the same |
| Time for a picture, a scan, a chart, a prompt | 1.2 s, 1.6 s, 1.0 s, 1.0 s | 2.0 s, 2.5 s, 1.4 s, 0.8 s |

Large files with pictures on, one box: text of 810 KB 33 s, CSV with 20,000 rows 84 s and with 200,000 rows 111 s, Excel with 100,000 rows 55 s, PDF of 200 pages 13 s, scan of 60 pages 14 s, zip with 100 Word files 5 s. All 15 secrets were found; the same two stock lists were stopped by mistake.

## 10. Coding tools

One box. Every developer's tool works at the same moment, sends 3 to 4 KB of public code, waits for the check and goes on about 12 seconds later.

| Developers | Half done in | 95 % done in | Failed |
|---|---|---|---|
| 10 | 0.43 s | 0.8 s | 0 |
| 25 | 0.59 s | 2.1 s | 0 |
| 50 | 2.5 s | 5.2 s | 0 |
| 100 | 15.5 s | 19 s | 0 |

Rules stopped 1.5 to 3 % of the pieces, mostly e-mail addresses in licence headers.

## 11. Fingerprints

On this laptop, with a customer list of 200,000 rows and a manual of 5.9 MB protected.

| | |
|---|---|
| Adding the list, the manual | 0.3 s, 0.5 s |
| What each laptop downloads | 9.8 MB |
| Memory of the agent | about 32 MB |
| Checking a prompt, 100 KB, 1 MB, 10 MB | 2 ms, 28 ms, 0.27 s, 2.4 s |

## 12. Two hours without a break

One box with pictures switched on, 200 people with 20 checks an hour each, through real gates. 7,965 checks, none failed.

| Half hour | Prompt: half done in | Prompt: 95 % done in | Large file: half done in | Large file: 95 % done in |
|---|---|---|---|---|
| 1 | 0.7 s | 17 s | 13 s | 58 s |
| 2 | 0.3 s | 20 s | 13 s | 68 s |
| 3 | 0.3 s | 10 s | 11 s | 41 s |
| 4 | 0.3 s | 7 s | 13 s | 36 s |

**The short runs of section 1 looked too good for the slowest prompts.** There, 95 % were done in 4.2 s. Over two hours, several large files sometimes arrive together and prompts wait behind them. Other tests of ours ran on the same PC during part of the time, so some of the wait may come from them. It did not get slower with time.

## 13. When Qwen stops, and many pictures at once

**Qwen killed while 360 people work** (two checks a second, one in four private). It was away for 86 seconds.

| | Checks | Held with a message | Private text let out |
|---|---|---|---|
| Before | 121 | 1 | 0 |
| While away | 177 | 116 | 0 |
| After | 120 | 0 | 0 |

The other 61 waited until Qwen was back. The first check finished 1.1 seconds after its return. For the next minute half the prompts took 6 seconds or more, until the queue was gone.

**Scans and pictures sent in the same moment,** one box:

| Files at once | Half done in | All done in | Private ones let out |
|---|---|---|---|
| 1 | 1.0 s | 2.3 s each | 0 of 10 |
| 10 | 3.9 s | 5.6 s | 0 of 10 |
| 30 | 14 s | 19 s | 0 of 16 |
| 60 | 18 s | 28 s | 0 of 32 |

## 14. Two invented companies

A defence maker and an AI software company, 144 exam cases with 0.1.26 (another 144 were used for teaching). Typed prompts, Office files, PDFs, code, logs, scans, phone photos, screenshots and charts, 16 of them long.

| | Marked files stopped | Unmarked private ones stopped | Harmless ones stopped by mistake |
|---|---|---|---|
| Fixed rules, 0.1.25 | 14 of 48 | 10 of 56 | 9 of 40 |
| Fixed rules, 0.1.26 | 28 of 48 | 10 of 56 | 3 of 40 |
| Rules and Qwen, 0.1.25 | 48 of 48 | 56 of 56 | 11 of 40 |
| Rules and Qwen, 0.1.26 | 48 of 48 | 56 of 56 | 7 of 40 |
| Rules and Qwen, 0.1.26, told what the company keeps private | 48 of 48 | 56 of 56 | 6 of 40 |

The cases were written by AI agents that knew nothing of Cordon's rules, and no person checked them one by one. Two messages had to be asked again, because the test script had first left out their private half. With four files at a time, long files took 20 to 65 seconds. The test of section 4 gave the same result with 0.1.26: 96 of 96 private ones stopped, 6 of 94 harmless ones by mistake.

## 15. False alarms of the fixed rules, 0.1.27

Rules only, without Qwen. The harmless texts were chosen to be difficult: code, public reports, invoices, timetables.

| | 0.1.26 | 0.1.27 |
|---|---|---|
| Harmless texts of our own set, stopped | 63 of 111 | 9 of 111 |
| Harmless texts not used while improving the rules, stopped | 30 of 55 | 9 of 55 |
| Private texts in the same two sets, stopped | 117 of 117 | 117 of 117 |
| Files of open-source code, stopped | 119 of 4,000 | 112 of 4,000 |

Still stopped by mistake: published results, company news and adverts with a salary, some homework, 10-digit part numbers. To get there, some things are no longer found by rules alone: card numbers in unusual groups without a word such as "card", and default passwords on the own computer. The tests of sections 4 and 14 with Qwen were not repeated with 0.1.27.

## 16. Docker and Linux on Windows, 0.1.27

- **Linux (WSL), on a Windows 11 test PC:** with 0.1.26, OpenAI, ordinary websites and QUIC were all open from Linux. With 0.1.27 all were closed in 12 of 12 tries: in a Linux that was already running, after a restart, and with ten changed settings. A stand-in Ollama and Codex were ended after 27 seconds; other Linux programs went on. After removing Cordon everything was open again.
- **Docker, on a laptop:** a container with a stand-in Ollama was found and stopped. 21 other containers went on running.
- Ordinary websites are closed in Linux too. They open only when the agent is set as proxy by hand in WSL's mirrored network mode.
- Not tested: Windows Sandbox, VirtualBox, VMware, and a WSL newer than 2.4.12.

## Not measured yet

- A normal working day of real people, with their own documents.
- What the agent costs a laptop in processor time and battery over a day.
- One large server card in place of several farm boxes.

## 17. Files up to 200 MB, 0.1.28

On this laptop. A stand-in took the place of the model and answered at once, so the times are Cordon's own.

| File | Time | Most memory | Result |
|---|---|---|---|
| 63 MB text with a few letters like é, 0.1.27 | 75.7 s | 657 MB | card found |
| The same, 0.1.28 | 5.1 s | 653 MB | card found |
| 198 MB English text, rules only | 7.2 s | 680 MB | card found |
| 190 MB text with é and –, and pieces for the model | 17.2 s | 1,158 MB | card found |
| 190 MB upload from a browser, through the agent | 6.6 s | 979 MB | stopped |
| 206 MB, 400 MB and 1,500 MB | under 1 s | no more | refused |

- **Before 0.1.28 one letter such as é, ₹ or – made the fixed rules about 27 times slower.** Text in Hindi or German was always slow.
- **Very long text can now be read in pieces, if the company allows it.** With that setting, a remark about a takeover was found in 5 MB and in 190 MB of meeting notes: Cordon picked its piece among the 80 for the model. We have not yet measured with Qwen how many secrets in ordinary words are missed.
- Add Qwen's own time for 80 pieces: about one minute on one box (section 5).
