// Package constant holds the values that define what this build produces: the
// file types it can write, the sizes it defaults to, and the version number
// that says which bytes those add up to.
//
// The types a bulk run or a manifest can create:
//   - Text and documents: .txt, .md, .docx, .pdf, and .docm and .xlsm with
//     one inert macro (a manifest can also write .xlsx)
//   - Images and media: .png, .jpg, .mp4
//   - Data and markup: .csv, .json, .jsonl, .xml, .html
//   - Logs: .log, .syslog, .evtx, and Linux's wtmp and audit.log
//   - Archives: .zip
//   - Email: .eml, .mbox
//   - Browser history: .db (Chrome urls and visits), .sqlite (Firefox places)
//   - Windows artifacts: .reg, .exe (a real PE image with headers, sections of
//     filler, an import table and a version resource, holding no code), .lnk,
//     .pf and NTUSER.DAT
//
// Every one is built to be read by a forensic tool rather than used by the
// application that owns it: the structure a parser walks is there, and the
// payload inside it is invented.
package constant

const (
	// FileNameLen is how many characters long an invented file or directory
	// name is, before its extension.
	FileNameLen = 10
	// ContentLen is how many bytes of invented content a bulk file carries
	// when nothing says otherwise.
	ContentLen = 200000
)

// GeneratorVersion identifies the byte output of this build. It is bumped by
// every change that alters a covered output (file and stream content, the
// dry-run listing, the ledger, the answer key, the modelled timeline, the
// run manifest) for some seed and input, and is never reused for different
// bytes.
//
// Version 1 matches 7accc8d for valid inputs. Version 2 draws every random
// value from a stream keyed by the operation (prng), reads no wall clock,
// writes empty content as empty and runs playbooks in time order. Version 3
// sets all four times from the scenario, settles and verifies them, copies
// streams with a copy, writes a ledger, and lists intended times in the
// dry-run listing. Version 4 adds MD5s, the kind of a deleted object, the
// stream an ads or motw wrote, the object a rotate moves and the explicit
// time fields to the ledger, and writes the answer key. Version 5 makes the
// tool answerable for what it claims: it verifies every time it set by reading
// it back, records what it could not do, and writes a modelled timeline beside
// the observed one. Version 6 builds the bulk eml, mbox and pdf with the same
// builders the email and pdf formats use, rather than a second hand-written
// copy of each: a generated message carries canonical folded headers and a
// Message-ID, an mbox escapes a body line beginning "From " and dates its
// separator the way mbox does, and a pdf is paginated with margins and with
// its first line on the page. Version 7 adds the forensic artefacts to bulk
// mode (a shortcut, a prefetch file, an event log, NTUSER.DAT, wtmp,
// audit.log, and a .docm and .xlsm with an inert macro) and writes a bulk
// corpus in the plan's order; gives each created and modified fact in the
// answer key its MD5; and records the slack, link and $FILE_NAME
// capabilities in the run manifest. Version 8 names no one: a bulk message
// goes from sender@example.com to recipient@example.com rather than between
// two people. Version 9 runs every scenario on one modelled host: an event
// log names the host's computer and the system process that logs each
// event, a shortcut the host's NetBIOS name and its target volume's serial,
// a prefetch file the host's volumes, and a Linux boot record the host's
// boot time and kernel; artefacts that name a process or logon of the host
// block take its values; and host.json records the model beside the output.
// Version 10 gives the host what a memory image of it needs: the Windows
// build it runs (whose boot processes it starts; Registry only from 17134),
// the DCOM launcher's and the RPC endpoint mapper's svchost.exe, each
// desktop session's font driver host and window manager as their virtual
// accounts, every process's threads, and each user-space process's loaded
// images, environment and current directory; no process or thread id is a
// multiple of 1024; and a memory block writes the memory image.
const GeneratorVersion = 10

const (
	TxtExtension    = ".txt"
	DocxExtension   = ".docx"
	PngExtension    = ".png"
	PdfExtension    = ".pdf"
	MP4Extension    = ".mp4"
	CsvExtension    = ".csv"
	JSONExtension   = ".json"
	XMLExtension    = ".xml"
	HTMLExtension   = ".html"
	LogExtension    = ".log"
	RegExtension    = ".reg"
	ZipExtension    = ".zip"
	JSONLExtension  = ".jsonl"
	EmlExtension    = ".eml"
	MboxExtension   = ".mbox"
	MdExtension     = ".md"
	SyslogExtension = ".syslog"
	ExeExtension    = ".exe"
	JpgExtension    = ".jpg"
	DBExtension     = ".db"
	SQLiteExtension = ".sqlite"
	LnkExtension    = ".lnk"
	EvtxExtension   = ".evtx"
	DocmExtension   = ".docm"
	XlsmExtension   = ".xlsm"
)
