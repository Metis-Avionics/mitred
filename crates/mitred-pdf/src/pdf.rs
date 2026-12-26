//! Deterministic hand-rolled PDF writer (A4, print-ready).
//!
//! Engine choice is recorded in `docs/reporting.md`: Typst and
//! Chromium need external binaries that are not product dependencies
//! here; genpdf is unmaintained (2021); printpdf's default feature set
//! pulls a GUI stack (141 crates in the probe) for a text report.
//! This writer is ~zero-dependency, byte-deterministic (no clock, no
//! randomness: metadata dates and the trailer ID derive from caller
//! input and content), and uses the PDF core Type1 fonts so no font
//! files are embedded or redistributed.
//!
//! The one glyph the core WinAnsi encoding lacks and the brand needs
//! is ē (Mētis). The core Helvetica/Times glyph sets do contain
//! `/emacron` and `/Emacron` (Adobe AFM, 315 glyphs), so the fonts
//! carry a `Differences` encoding remapping two unused WinAnsi slots
//! to those glyphs, plus a `ToUnicode` CMap so text extraction
//! returns the correct Unicode. Unsupported characters are a typed
//! refusal, never a silent `.notdef` box.
//!
//! Glyph widths are the Adobe AFM widths for the six core fonts used,
//! generated into `widths.rs`; wrapping is therefore exact, not
//! estimated.

use crate::ReportError;
use crate::widths;

/// A4 in PostScript points.
pub const PAGE_WIDTH: f32 = 595.28;
pub const PAGE_HEIGHT: f32 = 841.89;
const MARGIN: f32 = 54.0;
const CONTENT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;
const TOP: f32 = PAGE_HEIGHT - 78.0;
const BOTTOM: f32 = 64.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Font {
    Helvetica,
    HelveticaBold,
    HelveticaOblique,
    Times,
    TimesBold,
    TimesItalic,
}

impl Font {
    fn resource(self) -> &'static str {
        match self {
            Font::Helvetica => "F1",
            Font::HelveticaBold => "F2",
            Font::HelveticaOblique => "F3",
            Font::Times => "F4",
            Font::TimesBold => "F5",
            Font::TimesItalic => "F6",
        }
    }
    fn base_name(self) -> &'static str {
        match self {
            Font::Helvetica => "Helvetica",
            Font::HelveticaBold => "Helvetica-Bold",
            Font::HelveticaOblique => "Helvetica-Oblique",
            Font::Times => "Times-Roman",
            Font::TimesBold => "Times-Bold",
            Font::TimesItalic => "Times-Italic",
        }
    }
    fn table(self) -> &'static [(u32, u16)] {
        match self {
            Font::Helvetica => widths::HELVETICA,
            Font::HelveticaBold => widths::HELVETICA_BOLD,
            Font::HelveticaOblique => widths::HELVETICA_OBLIQUE,
            Font::Times => widths::TIMES,
            Font::TimesBold => widths::TIMES_BOLD,
            Font::TimesItalic => widths::TIMES_ITALIC,
        }
    }
    /// Width of `text` in points at `size`; typed refusal on any
    /// character outside the supported charset.
    pub fn text_width(self, text: &str, size: f32) -> Result<f32, ReportError> {
        let mut units: u32 = 0;
        for c in text.chars() {
            let w = self
                .table()
                .binary_search_by_key(&(c as u32), |e| e.0)
                .map(|i| self.table()[i].1)
                .map_err(|_| ReportError::UnsupportedCharacter { character: c })?;
            units += u32::from(w);
        }
        Ok(units as f32 * size / 1000.0)
    }
}

/// Single-byte encoding: WinAnsi identity for ASCII/Latin-1, the
/// WinAnsi punctuation block, and Differences-remapped slots for the
/// macron vowels the brand needs.
fn encode_char(c: char) -> Option<u8> {
    match c {
        '\u{20AC}' => Some(0x80), // €
        '\u{0113}' => Some(0x81), // ē via /emacron
        '\u{201A}' => Some(0x82),
        '\u{2026}' => Some(0x85), // …
        '\u{2020}' => Some(0x86),
        '\u{2021}' => Some(0x87),
        '\u{2030}' => Some(0x89),
        '\u{2018}' => Some(0x91),
        '\u{2019}' => Some(0x92),
        '\u{201C}' => Some(0x93),
        '\u{201D}' => Some(0x94),
        '\u{2022}' => Some(0x95), // •
        '\u{2013}' => Some(0x96), // –
        '\u{2014}' => Some(0x97), // —
        '\u{0112}' => Some(0x8D), // Ē via /Emacron
        '\u{0101}' => Some(0x8F), // ā via /amacron
        '\u{0100}' => Some(0x90), // Ā via /Amacron
        c if (' '..='~').contains(&c) => Some(c as u8),
        c if ('\u{00A0}'..='\u{00FF}').contains(&c) => Some(c as u8),
        _ => None,
    }
}

fn decode_byte(b: u8) -> Option<char> {
    match b {
        0x80 => Some('€'),
        0x81 => Some('ē'),
        0x85 => Some('…'),
        0x8D => Some('Ē'),
        0x8F => Some('ā'),
        0x90 => Some('Ā'),
        0x91 => Some('‘'),
        0x92 => Some('’'),
        0x93 => Some('“'),
        0x94 => Some('”'),
        0x95 => Some('•'),
        0x96 => Some('–'),
        0x97 => Some('—'),
        0x20..=0x7E => Some(b as char),
        0xA0..=0xFF => char::from_u32(u32::from(b)),
        _ => None,
    }
}

fn pdf_string(text: &str) -> Result<String, ReportError> {
    let mut out = String::from("(");
    for c in text.chars() {
        let byte = encode_char(c).ok_or(ReportError::UnsupportedCharacter { character: c })?;
        match byte {
            b'(' | b')' | b'\\' => {
                out.push('\\');
                out.push(byte as char);
            }
            0x20..=0x7E => out.push(byte as char),
            _ => out.push_str(&format!("\\{byte:03o}")),
        }
    }
    out.push(')');
    Ok(out)
}

/// UTF-16BE hex string for metadata (brand macron included).
fn pdf_text_string(text: &str) -> String {
    let mut out = String::from("<FEFF");
    for unit in text.encode_utf16() {
        out.push_str(&format!("{unit:04X}"));
    }
    out.push('>');
    out
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Colour(pub f32, pub f32, pub f32);

pub const NAVY: Colour = Colour(0.055, 0.137, 0.247);
pub const NAVY_LIGHT: Colour = Colour(0.906, 0.933, 0.965);
pub const INK: Colour = Colour(0.10, 0.11, 0.13);
pub const MUTED: Colour = Colour(0.38, 0.41, 0.46);
pub const RULE: Colour = Colour(0.78, 0.81, 0.85);
pub const AMBER_BG: Colour = Colour(0.984, 0.945, 0.855);
pub const AMBER_EDGE: Colour = Colour(0.72, 0.48, 0.05);
pub const RED_BG: Colour = Colour(0.976, 0.906, 0.906);
pub const RED_EDGE: Colour = Colour(0.62, 0.15, 0.15);
pub const GREEN_BG: Colour = Colour(0.906, 0.953, 0.918);
pub const GREEN_EDGE: Colour = Colour(0.16, 0.45, 0.25);
pub const WHITE: Colour = Colour(1.0, 1.0, 1.0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Warn,
    Danger,
    Good,
}

impl Tone {
    fn colours(self) -> (Colour, Colour) {
        match self {
            Tone::Info => (NAVY_LIGHT, NAVY),
            Tone::Warn => (AMBER_BG, AMBER_EDGE),
            Tone::Danger => (RED_BG, RED_EDGE),
            Tone::Good => (GREEN_BG, GREEN_EDGE),
        }
    }
}

/// Layout blocks the report renderer composes. Inline `**bold**` and
/// `*italic*` markup is supported in paragraph/bullet/table text.
#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    H1(String),
    H2(String),
    H3(String),
    Para(String),
    Bullet(String),
    Callout {
        title: String,
        body: String,
        tone: Tone,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
        widths: Vec<f32>,
    },
    KeyValues(Vec<(String, String)>),
    Spacer(f32),
    Rule,
    PageBreak,
}

/// Cover-page specification, drawn as page 1.
#[derive(Debug, Clone, PartialEq)]
pub struct Cover {
    pub issuer: String,
    pub issuer_sub: String,
    pub title: String,
    pub subtitle: String,
    pub sample: bool,
    /// (label, value) rows printed on the cover.
    pub meta: Vec<(String, String)>,
    pub notice: String,
}

/// A whole document: cover + blocks + running header/footer + metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub cover: Option<Cover>,
    pub blocks: Vec<Block>,
    pub header_left: String,
    pub header_right: String,
    pub footer_left: String,
    pub title: String,
    pub author: String,
    pub subject: String,
    /// `YYYY-MM-DD`, caller-supplied; becomes the PDF dates.
    pub date: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    Regular,
    Bold,
    Italic,
}

fn styled_font(base: Font, style: Style) -> Font {
    match (base, style) {
        (Font::Times, Style::Bold) | (Font::TimesBold, _) => Font::TimesBold,
        (Font::Times, Style::Italic) => Font::TimesItalic,
        (Font::Helvetica, Style::Bold) | (Font::HelveticaBold, _) => Font::HelveticaBold,
        (Font::Helvetica, Style::Italic) => Font::HelveticaOblique,
        (f, _) => f,
    }
}

/// Split `**bold**` / `*italic*` markup into styled spans.
fn parse_markup(text: &str) -> Vec<(String, Style)> {
    let mut spans = Vec::new();
    let mut rest = text;
    let mut style = Style::Regular;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("**") {
            if style == Style::Bold {
                style = Style::Regular;
            } else {
                style = Style::Bold;
            }
            rest = after;
        } else if let Some(after) = rest.strip_prefix('*') {
            if style == Style::Italic {
                style = Style::Regular;
            } else {
                style = Style::Italic;
            }
            rest = after;
        } else {
            let next = rest.find('*').unwrap_or(rest.len());
            let (chunk, tail) = rest.split_at(next);
            if !chunk.is_empty() {
                spans.push((chunk.to_string(), style));
            }
            rest = tail;
        }
    }
    spans
}

/// One wrapped line: styled word runs with measured width.
struct Line {
    runs: Vec<(String, Style)>,
}

fn wrap(text: &str, base: Font, size: f32, max_width: f32) -> Result<Vec<Line>, ReportError> {
    // Tokenise into words carrying their style; spaces are separators.
    let mut words: Vec<(String, Style)> = Vec::new();
    for (chunk, style) in parse_markup(text) {
        for (i, word) in chunk.split(' ').enumerate() {
            if word.is_empty() {
                continue;
            }
            // Preserve a leading space marker when the chunk began
            // with one and it is not the first word overall.
            let _ = i;
            words.push((word.to_string(), style));
        }
    }
    if words.is_empty() {
        return Ok(vec![Line { runs: Vec::new() }]);
    }
    let space_w = base.text_width(" ", size)?;
    let mut lines: Vec<Line> = Vec::new();
    let mut current: Vec<(String, Style)> = Vec::new();
    let mut current_w = 0.0f32;
    for (word, style) in words {
        let font = styled_font(base, style);
        let mut word_w = font.text_width(&word, size)?;
        // Split over-long words by character so layout never overflows.
        let mut word = word;
        while word_w > max_width && word.chars().count() > 1 {
            let mut cut = word.len();
            while cut > 0 && font.text_width(&word[..cut], size)? > max_width {
                cut = word[..cut]
                    .char_indices()
                    .last()
                    .map(|(i, _)| i)
                    .unwrap_or(0);
            }
            if cut == 0 {
                break;
            }
            let (head, tail) = word.split_at(cut);
            let head = head.to_string();
            let tail = tail.to_string();
            if !current.is_empty() {
                lines.push(Line {
                    runs: std::mem::take(&mut current),
                });
                current_w = 0.0;
            }
            lines.push(Line {
                runs: vec![(head, style)],
            });
            word = tail;
            word_w = font.text_width(&word, size)?;
        }
        let needed = if current.is_empty() {
            word_w
        } else {
            space_w + word_w
        };
        if !current.is_empty() && current_w + needed > max_width {
            lines.push(Line {
                runs: std::mem::take(&mut current),
            });
            current_w = 0.0;
        }
        if !current.is_empty() {
            current_w += space_w;
            // Append the separating space to the previous run if the
            // style matches, else start the word with it.
            if let Some(last) = current.last_mut()
                && last.1 == style
            {
                last.0.push(' ');
            }
            if current.last().is_some_and(|l| l.1 != style) {
                current.push((format!(" {word}"), style));
                current_w += word_w;
                continue;
            }
        }
        match current.last_mut() {
            Some(last) if last.1 == style => last.0.push_str(&word),
            _ => current.push((word, style)),
        }
        current_w += word_w;
    }
    if !current.is_empty() {
        lines.push(Line { runs: current });
    }
    Ok(lines)
}

struct Painter {
    pages: Vec<String>,
    ops: String,
    y: f32,
}

impl Painter {
    fn new() -> Self {
        Painter {
            pages: Vec::new(),
            ops: String::new(),
            y: TOP,
        }
    }
    fn new_page(&mut self) {
        self.pages.push(std::mem::take(&mut self.ops));
        self.y = TOP;
    }
    fn ensure(&mut self, height: f32) {
        if self.y - height < BOTTOM {
            self.new_page();
        }
    }
    fn colour(&mut self, c: Colour) {
        self.ops
            .push_str(&format!("{:.3} {:.3} {:.3} rg\n", c.0, c.1, c.2));
    }
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, c: Colour) {
        self.ops.push_str(&format!(
            "{:.3} {:.3} {:.3} rg {:.2} {:.2} {:.2} {:.2} re f\n",
            c.0, c.1, c.2, x, y, w, h
        ));
    }
    fn line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, width: f32, c: Colour) {
        self.ops.push_str(&format!(
            "{:.3} {:.3} {:.3} RG {:.2} w {:.2} {:.2} m {:.2} {:.2} l S\n",
            c.0, c.1, c.2, width, x1, y1, x2, y2
        ));
    }
    fn text(
        &mut self,
        x: f32,
        y: f32,
        font: Font,
        size: f32,
        colour: Colour,
        text: &str,
    ) -> Result<f32, ReportError> {
        self.colour(colour);
        self.ops.push_str(&format!(
            "BT /{} {:.2} Tf {:.2} {:.2} Td {} Tj ET\n",
            font.resource(),
            size,
            x,
            y,
            pdf_string(text)?
        ));
        font.text_width(text, size)
    }
    /// Draw one wrapped line at (x, y); returns nothing (caller moves y).
    fn draw_line(
        &mut self,
        x: f32,
        y: f32,
        line: &Line,
        base: Font,
        size: f32,
        colour: Colour,
    ) -> Result<(), ReportError> {
        let mut cx = x;
        for (run, style) in &line.runs {
            let font = styled_font(base, *style);
            cx += self.text(cx, y, font, size, colour, run)?;
        }
        Ok(())
    }
}

fn draw_cover(p: &mut Painter, cover: &Cover) -> Result<(), ReportError> {
    // Navy masthead band.
    p.rect(0.0, PAGE_HEIGHT - 168.0, PAGE_WIDTH, 168.0, NAVY);
    p.rect(0.0, PAGE_HEIGHT - 174.0, PAGE_WIDTH, 6.0, AMBER_EDGE);
    p.text(
        MARGIN,
        PAGE_HEIGHT - 84.0,
        Font::HelveticaBold,
        30.0,
        WHITE,
        &cover.issuer,
    )?;
    p.text(
        MARGIN,
        PAGE_HEIGHT - 108.0,
        Font::Helvetica,
        11.5,
        WHITE,
        &cover.issuer_sub,
    )?;
    if cover.sample {
        let label = "SAMPLE REPORT";
        let w = Font::HelveticaBold.text_width(label, 11.0)? + 20.0;
        p.rect(
            PAGE_WIDTH - MARGIN - w,
            PAGE_HEIGHT - 96.0,
            w,
            24.0,
            AMBER_EDGE,
        );
        p.text(
            PAGE_WIDTH - MARGIN - w + 10.0,
            PAGE_HEIGHT - 88.0,
            Font::HelveticaBold,
            11.0,
            WHITE,
            label,
        )?;
    }
    // Title block.
    let mut y = PAGE_HEIGHT - 248.0;
    for line in wrap(&cover.title, Font::HelveticaBold, 25.0, CONTENT_WIDTH)? {
        p.draw_line(MARGIN, y, &line, Font::HelveticaBold, 25.0, NAVY)?;
        y -= 31.0;
    }
    y -= 6.0;
    for line in wrap(
        &cover.subtitle,
        Font::TimesItalic,
        13.5,
        CONTENT_WIDTH - 40.0,
    )? {
        p.draw_line(MARGIN, y, &line, Font::TimesItalic, 13.5, MUTED)?;
        y -= 19.0;
    }
    y -= 26.0;
    p.line(MARGIN, y + 14.0, PAGE_WIDTH - MARGIN, y + 14.0, 0.7, RULE);
    for (label, value) in &cover.meta {
        p.text(
            MARGIN,
            y,
            Font::HelveticaBold,
            9.0,
            MUTED,
            &label.to_uppercase(),
        )?;
        let value_lines = wrap(value, Font::Helvetica, 10.5, CONTENT_WIDTH - 150.0)?;
        let mut vy = y;
        for line in &value_lines {
            p.draw_line(MARGIN + 150.0, vy, line, Font::Helvetica, 10.5, INK)?;
            vy -= 14.5;
        }
        y = vy - 8.0;
    }
    y -= 10.0;
    // Notice callout.
    let (bg, edge) = if cover.sample {
        (AMBER_BG, AMBER_EDGE)
    } else {
        (NAVY_LIGHT, NAVY)
    };
    let lines = wrap(&cover.notice, Font::Helvetica, 9.5, CONTENT_WIDTH - 28.0)?;
    let h = lines.len() as f32 * 13.5 + 22.0;
    p.rect(MARGIN, y - h + 14.0, CONTENT_WIDTH, h, bg);
    p.rect(MARGIN, y - h + 14.0, 3.5, h, edge);
    let mut ny = y - 4.0;
    for line in &lines {
        p.draw_line(MARGIN + 14.0, ny, line, Font::Helvetica, 9.5, INK)?;
        ny -= 13.5;
    }
    p.new_page();
    Ok(())
}

fn draw_block(p: &mut Painter, block: &Block) -> Result<(), ReportError> {
    match block {
        Block::PageBreak => {
            if !p.ops.is_empty() {
                p.new_page();
            }
        }
        Block::Spacer(h) => {
            p.y -= h;
            if p.y < BOTTOM {
                p.new_page();
            }
        }
        Block::Rule => {
            p.ensure(14.0);
            p.line(MARGIN, p.y, PAGE_WIDTH - MARGIN, p.y, 0.7, RULE);
            p.y -= 14.0;
        }
        Block::H1(text) => {
            p.ensure(72.0);
            p.y -= 22.0;
            p.rect(MARGIN, p.y + 18.0, 26.0, 3.0, AMBER_EDGE);
            for line in wrap(text, Font::HelveticaBold, 17.0, CONTENT_WIDTH)? {
                p.ensure(24.0);
                p.draw_line(MARGIN, p.y, &line, Font::HelveticaBold, 17.0, NAVY)?;
                p.y -= 22.0;
            }
            p.y -= 4.0;
        }
        Block::H2(text) => {
            p.ensure(48.0);
            p.y -= 10.0;
            for line in wrap(text, Font::HelveticaBold, 12.5, CONTENT_WIDTH)? {
                p.ensure(20.0);
                p.draw_line(MARGIN, p.y, &line, Font::HelveticaBold, 12.5, NAVY)?;
                p.y -= 17.0;
            }
            p.y -= 2.0;
        }
        Block::H3(text) => {
            p.ensure(40.0);
            p.y -= 8.0;
            for line in wrap(text, Font::HelveticaBold, 10.5, CONTENT_WIDTH)? {
                p.ensure(17.0);
                p.draw_line(MARGIN, p.y, &line, Font::HelveticaBold, 10.5, INK)?;
                p.y -= 15.0;
            }
            p.y -= 1.0;
        }
        Block::Para(text) => {
            for line in wrap(text, Font::Times, 10.8, CONTENT_WIDTH)? {
                p.ensure(15.5);
                p.draw_line(MARGIN, p.y, &line, Font::Times, 10.8, INK)?;
                p.y -= 15.5;
            }
            p.y -= 5.0;
        }
        Block::Bullet(text) => {
            let lines = wrap(text, Font::Times, 10.8, CONTENT_WIDTH - 18.0)?;
            for (i, line) in lines.iter().enumerate() {
                p.ensure(15.5);
                if i == 0 {
                    p.text(MARGIN + 4.0, p.y, Font::Helvetica, 10.8, NAVY, "•")?;
                }
                p.draw_line(MARGIN + 18.0, p.y, line, Font::Times, 10.8, INK)?;
                p.y -= 15.5;
            }
            p.y -= 3.0;
        }
        Block::Callout { title, body, tone } => {
            let (bg, edge) = tone.colours();
            let title_lines = wrap(title, Font::HelveticaBold, 9.5, CONTENT_WIDTH - 28.0)?;
            let body_lines = wrap(body, Font::Helvetica, 9.5, CONTENT_WIDTH - 28.0)?;
            let total = (title_lines.len() + body_lines.len()) as f32 * 13.5 + 20.0;
            if total <= TOP - BOTTOM {
                p.ensure(total + 8.0);
            }
            // Draw in page-sized chunks; the box is redrawn per chunk.
            let mut all: Vec<(&Line, Font)> = title_lines
                .iter()
                .map(|l| (l, Font::HelveticaBold))
                .chain(body_lines.iter().map(|l| (l, Font::Helvetica)))
                .collect();
            while !all.is_empty() {
                let avail = ((p.y - BOTTOM - 20.0) / 13.5).floor().max(1.0) as usize;
                let take = avail.min(all.len());
                let chunk: Vec<(&Line, Font)> = all.drain(..take).collect();
                let h = chunk.len() as f32 * 13.5 + 18.0;
                p.rect(MARGIN, p.y - h + 13.0, CONTENT_WIDTH, h, bg);
                p.rect(MARGIN, p.y - h + 13.0, 3.5, h, edge);
                let mut cy = p.y - 3.0;
                for (line, font) in chunk {
                    p.draw_line(MARGIN + 14.0, cy, line, font, 9.5, INK)?;
                    cy -= 13.5;
                }
                p.y -= h + 6.0;
                if !all.is_empty() {
                    p.new_page();
                }
            }
        }
        Block::KeyValues(rows) => {
            for (label, value) in rows {
                let value_lines = wrap(value, Font::Helvetica, 9.5, CONTENT_WIDTH - 168.0)?;
                let span = (value_lines.len().saturating_sub(1)) as f32 * 13.0;
                p.ensure(span + 24.0);
                p.text(
                    MARGIN,
                    p.y,
                    Font::HelveticaBold,
                    9.0,
                    MUTED,
                    &label.to_uppercase(),
                )?;
                let mut vy = p.y;
                for line in &value_lines {
                    p.draw_line(MARGIN + 168.0, vy, line, Font::Helvetica, 9.5, INK)?;
                    vy -= 13.0;
                }
                let separator = p.y - span - 6.0;
                p.line(MARGIN, separator, PAGE_WIDTH - MARGIN, separator, 0.4, RULE);
                p.y = separator - 14.0;
            }
            p.y -= 2.0;
        }
        Block::Table {
            headers,
            rows,
            widths,
        } => {
            let total_w: f32 = widths.iter().sum();
            let col_w: Vec<f32> = widths.iter().map(|w| CONTENT_WIDTH * w / total_w).collect();
            let draw_header = |p: &mut Painter| -> Result<(), ReportError> {
                let mut header_cells: Vec<Vec<Line>> = Vec::new();
                let mut max_lines = 1usize;
                for (i, h) in headers.iter().enumerate() {
                    let lines = wrap(h, Font::HelveticaBold, 8.5, col_w[i] - 12.0)?;
                    max_lines = max_lines.max(lines.len());
                    header_cells.push(lines);
                }
                let h = max_lines as f32 * 11.5 + 10.0;
                if p.y - h < BOTTOM + 24.0 {
                    p.new_page();
                    p.y = TOP + 10.0;
                }
                p.rect(MARGIN, p.y - h, CONTENT_WIDTH, h, NAVY);
                let mut x = MARGIN;
                for (i, cell) in header_cells.iter().enumerate() {
                    let mut cy = p.y - 14.5;
                    for line in cell {
                        p.draw_line(x + 6.0, cy, line, Font::HelveticaBold, 8.5, WHITE)?;
                        cy -= 11.5;
                    }
                    x += col_w[i];
                }
                p.y -= h;
                Ok(())
            };
            p.y += 10.0;
            draw_header(p)?;
            for (row_idx, row) in rows.iter().enumerate() {
                let mut cells: Vec<Vec<Line>> = Vec::new();
                let mut max_lines = 1usize;
                for (i, cell) in row.iter().enumerate() {
                    let w = col_w.get(i).copied().unwrap_or(80.0);
                    let lines = wrap(cell, Font::Helvetica, 8.8, w - 12.0)?;
                    max_lines = max_lines.max(lines.len());
                    cells.push(lines);
                }
                let h = max_lines as f32 * 12.0 + 9.0;
                if p.y - h < BOTTOM {
                    p.new_page();
                    p.y = TOP + 10.0;
                    draw_header(p)?;
                }
                if row_idx % 2 == 1 {
                    p.rect(MARGIN, p.y - h, CONTENT_WIDTH, h, NAVY_LIGHT);
                }
                let mut x = MARGIN;
                for (i, cell) in cells.iter().enumerate() {
                    let mut cy = p.y - 13.0;
                    for line in cell {
                        p.draw_line(x + 6.0, cy, line, Font::Helvetica, 8.8, INK)?;
                        cy -= 12.0;
                    }
                    x += col_w[i];
                }
                p.line(MARGIN, p.y - h, PAGE_WIDTH - MARGIN, p.y - h, 0.4, RULE);
                p.y -= h;
            }
            p.y -= 16.0;
        }
    }
    Ok(())
}

fn header_footer(
    doc: &Document,
    page: usize,
    total: usize,
    is_cover: bool,
) -> Result<String, ReportError> {
    let mut p = Painter {
        pages: Vec::new(),
        ops: String::new(),
        y: TOP,
    };
    if !is_cover {
        p.text(
            MARGIN,
            PAGE_HEIGHT - 44.0,
            Font::HelveticaBold,
            8.5,
            NAVY,
            &doc.header_left,
        )?;
        let w = Font::Helvetica.text_width(&doc.header_right, 8.5)?;
        p.text(
            PAGE_WIDTH - MARGIN - w,
            PAGE_HEIGHT - 44.0,
            Font::Helvetica,
            8.5,
            MUTED,
            &doc.header_right,
        )?;
        p.line(
            MARGIN,
            PAGE_HEIGHT - 52.0,
            PAGE_WIDTH - MARGIN,
            PAGE_HEIGHT - 52.0,
            0.6,
            RULE,
        );
    }
    p.line(MARGIN, 48.0, PAGE_WIDTH - MARGIN, 48.0, 0.6, RULE);
    p.text(MARGIN, 36.0, Font::Helvetica, 8.0, MUTED, &doc.footer_left)?;
    let page_label = format!("Page {page} of {total}");
    let w = Font::Helvetica.text_width(&page_label, 8.0)?;
    p.text(
        PAGE_WIDTH - MARGIN - w,
        36.0,
        Font::Helvetica,
        8.0,
        MUTED,
        &page_label,
    )?;
    Ok(p.ops)
}

fn to_unicode_cmap() -> String {
    let mut entries: Vec<(u8, char)> = Vec::new();
    for b in 0x20u8..=0xFF {
        if let Some(c) = decode_byte(b) {
            entries.push((b, c));
        }
    }
    let mut out = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
         1 begincodespacerange\n<00> <FF>\nendcodespacerange\n",
    );
    for chunk in entries.chunks(100) {
        out.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for (b, c) in chunk {
            out.push_str(&format!("<{b:02X}> <{:04X}>\n", *c as u32));
        }
        out.push_str("endbfchar\n");
    }
    out.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
    out
}

/// Render a document to PDF bytes. Deterministic: identical input
/// produces byte-identical output (asserted in tests).
pub fn render_pdf(doc: &Document) -> Result<Vec<u8>, ReportError> {
    let mut painter = Painter::new();
    if let Some(cover) = &doc.cover {
        draw_cover(&mut painter, cover)?;
    }
    for block in &doc.blocks {
        draw_block(&mut painter, block)?;
    }
    if !painter.ops.trim().is_empty() || painter.pages.is_empty() {
        painter.pages.push(std::mem::take(&mut painter.ops));
    }
    let total = painter.pages.len();
    let mut page_streams: Vec<String> = Vec::new();
    for (i, ops) in painter.pages.iter().enumerate() {
        let is_cover = doc.cover.is_some() && i == 0;
        let mut stream = header_footer(doc, i + 1, total, is_cover)?;
        stream.push_str(ops);
        page_streams.push(stream);
    }

    // Object layout: 1 catalog, 2 pages, 3 ToUnicode, 4..=9 fonts,
    // then page/content pairs, then info.
    let fonts = [
        Font::Helvetica,
        Font::HelveticaBold,
        Font::HelveticaOblique,
        Font::Times,
        Font::TimesBold,
        Font::TimesItalic,
    ];
    let first_page_obj = 10usize;
    let info_obj = first_page_obj + page_streams.len() * 2;
    let mut objects: Vec<(usize, Vec<u8>)> = Vec::new();

    objects.push((
        1,
        b"<< /Type /Catalog /Pages 2 0 R /PageMode /UseNone >>".to_vec(),
    ));
    let kids: Vec<String> = (0..page_streams.len())
        .map(|i| format!("{} 0 R", first_page_obj + i * 2))
        .collect();
    objects.push((
        2,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            page_streams.len()
        )
        .into_bytes(),
    ));
    let cmap = to_unicode_cmap();
    objects.push((
        3,
        format!("<< /Length {} >>\nstream\n{}endstream", cmap.len(), cmap).into_bytes(),
    ));
    for (i, font) in fonts.iter().enumerate() {
        objects.push((
            4 + i,
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{} \
                 /Encoding << /Type /Encoding /BaseEncoding /WinAnsiEncoding \
                 /Differences [129 /emacron 141 /Emacron 143 /amacron 144 /Amacron] >> \
                 /ToUnicode 3 0 R >>",
                font.base_name()
            )
            .into_bytes(),
        ));
    }
    let resources = "<< /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R /F4 7 0 R /F5 8 0 R /F6 9 0 R >> \
                     /ProcSet [/PDF /Text] >>";
    for (i, stream) in page_streams.iter().enumerate() {
        let page_obj = first_page_obj + i * 2;
        let content_obj = page_obj + 1;
        objects.push((
            page_obj,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH:.2} {PAGE_HEIGHT:.2}] \
                 /Resources {resources} /Contents {content_obj} 0 R >>"
            )
            .into_bytes(),
        ));
        objects.push((
            content_obj,
            format!(
                "<< /Length {} >>\nstream\n{}endstream",
                stream.len(),
                stream
            )
            .into_bytes(),
        ));
    }
    let pdf_date = format!("D:{}000000Z", doc.date.replace('-', ""));
    objects.push((
        info_obj,
        format!(
            "<< /Title {} /Author {} /Subject {} /Creator (mitred-pdf) \
             /Producer (mitred-pdf) /CreationDate ({pdf_date}) /ModDate ({pdf_date}) >>",
            pdf_text_string(&doc.title),
            pdf_text_string(&doc.author),
            pdf_text_string(&doc.subject),
        )
        .into_bytes(),
    ));

    objects.sort_by_key(|(n, _)| *n);
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<(usize, usize)> = Vec::new();
    for (num, body) in &objects {
        offsets.push((*num, out.len()));
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    let count = info_obj + 1;
    out.extend_from_slice(format!("xref\n0 {count}\n").as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    let offset_map: std::collections::BTreeMap<usize, usize> = offsets.into_iter().collect();
    for n in 1..count {
        out.extend_from_slice(format!("{:010} 00000 n \n", offset_map[&n]).as_bytes());
    }
    // Trailer ID: FNV-1a over the content streams — deterministic,
    // content-derived, no randomness or clock.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for stream in &page_streams {
        for b in stream.bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    let id = format!("{hash:016X}{hash:016X}");
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {count} /Root 1 0 R /Info {info_obj} 0 R \
             /ID [<{id}> <{id}>] >>\nstartxref\n{xref_pos}\n%%EOF\n"
        )
        .as_bytes(),
    );
    Ok(out)
}

/// Output validation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfInfo {
    pub pages: usize,
    pub bytes: usize,
    pub text_show_ops: usize,
}

/// Validate generated PDF bytes: header, EOF marker, page count > 0,
/// extractable text present (text-show operators + ToUnicode map).
pub fn validate_pdf(bytes: &[u8]) -> Result<PdfInfo, ReportError> {
    let text = String::from_utf8_lossy(bytes);
    if !bytes.starts_with(b"%PDF-") {
        return Err(ReportError::InvalidOutput {
            reason: "missing %PDF- header".to_string(),
        });
    }
    if !text.trim_end().ends_with("%%EOF") {
        return Err(ReportError::InvalidOutput {
            reason: "missing %%EOF marker".to_string(),
        });
    }
    let pages = text.matches("/Type /Page ").count() + text.matches("/Type /Page\n").count();
    if pages == 0 {
        return Err(ReportError::InvalidOutput {
            reason: "no pages found".to_string(),
        });
    }
    let text_show_ops = text.matches(" Tj").count();
    if text_show_ops == 0 || !text.contains("/ToUnicode") {
        return Err(ReportError::InvalidOutput {
            reason: "no extractable text (missing Tj operators or ToUnicode)".to_string(),
        });
    }
    Ok(PdfInfo {
        pages,
        bytes: bytes.len(),
        text_show_ops,
    })
}

/// Naive text extraction over our own content streams (literal-string
/// `Tj` operands decoded through the encoding table). Used by output
/// validation tests to prove the printed words — SAMPLE label, brand,
/// calibration labels — are really in the extractable text layer.
pub fn extract_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            // Parse a literal string, honouring escapes and nesting.
            let mut j = i + 1;
            let mut depth = 1usize;
            let mut decoded: Vec<u8> = Vec::new();
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'\\' if j + 1 < bytes.len() => {
                        let next = bytes[j + 1];
                        if next.is_ascii_digit() {
                            let mut value: u32 = 0;
                            let mut k = j + 1;
                            while k < bytes.len() && k < j + 4 && bytes[k].is_ascii_digit() {
                                value = value * 8 + u32::from(bytes[k] - b'0');
                                k += 1;
                            }
                            decoded.push(value as u8);
                            j = k;
                        } else {
                            decoded.push(next);
                            j += 2;
                        }
                    }
                    b'(' => {
                        depth += 1;
                        decoded.push(b'(');
                        j += 1;
                    }
                    b')' => {
                        depth -= 1;
                        if depth > 0 {
                            decoded.push(b')');
                        }
                        j += 1;
                    }
                    b => {
                        decoded.push(b);
                        j += 1;
                    }
                }
            }
            // Only keep strings that are shown text (followed by Tj).
            let tail = &bytes[j..bytes.len().min(j + 4)];
            if tail.windows(2).any(|w| w == b"Tj") {
                for b in decoded {
                    if let Some(c) = decode_byte(b) {
                        out.push(c);
                    }
                }
                out.push('\n');
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}
