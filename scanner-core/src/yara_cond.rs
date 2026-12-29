//! Strict compiler for the supported YARA condition subset.
//! Anything outside that subset fails to compile, so it can never evaluate to true.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cmp { Lt, Le, Gt, Ge, Eq, Ne }

impl Cmp {
    fn test(self, a: u64, b: u64) -> bool {
        match self {
            Cmp::Lt => a < b,
            Cmp::Le => a <= b,
            Cmp::Gt => a > b,
            Cmp::Ge => a >= b,
            Cmp::Eq => a == b,
            Cmp::Ne => a != b,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Cond {
    Or(Box<Cond>, Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Not(Box<Cond>),
    /// At least 'need' of the listed string indices matched.
    Of { need: usize, set: Vec<usize> },
    Size(Cmp, u64),
    Int { off: usize, width: usize, cmp: Cmp, val: u64 },
}

impl Cond {
    pub fn eval(&self, data: &[u8], m: &[bool]) -> bool {
        match self {
            Cond::Or(a, b) => a.eval(data, m) || b.eval(data, m),
            Cond::And(a, b) => a.eval(data, m) && b.eval(data, m),
            Cond::Not(a) => !a.eval(data, m),
            Cond::Of { need, set } => set.iter().filter(|&&i| m[i]).count() >= *need,
            Cond::Size(c, v) => c.test(data.len() as u64, *v),
            Cond::Int { off, width, cmp, val } => {
                match off.checked_add(*width).and_then(|e| data.get(*off..e)) {
                    Some(b) => {
                        let mut buf = [0u8; 8];
                        buf[..*width].copy_from_slice(b);
                        cmp.test(u64::from_le_bytes(buf), *val)
                    }
                    None => false,
                }
            }
        }
    }

    /// True unless the condition provably needs at least one matched string.
    pub fn may_match_empty(&self) -> bool {
        match self {
            Cond::Or(a, b) => a.may_match_empty() || b.may_match_empty(),
            Cond::And(a, b) => a.may_match_empty() && b.may_match_empty(),
            Cond::Of { need, .. } => *need == 0,
            _ => true,
        }
    }

    /// Smallest number of matched strings that can satisfy this condition.
    pub fn min_strings(&self) -> usize {
        match self {
            Cond::Or(a, b) => a.min_strings().min(b.min_strings()),
            Cond::And(a, b) => a.min_strings() + b.min_strings(),
            Cond::Of { need, .. } => *need,
            _ => 0,
        }
    }

    /// Shortest literal that alone can satisfy the condition, if a single string suffices.
    pub fn weakest_single(&self, lens: &[usize]) -> Option<usize> {
        match self {
            Cond::Or(a, b) => match (a.weakest_single(lens), b.weakest_single(lens)) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, y) => x.or(y),
            },
            Cond::And(a, b) => match (a.min_strings(), b.min_strings()) {
                (0, _) => b.weakest_single(lens),
                (_, 0) => a.weakest_single(lens),
                _ => None,
            },
            Cond::Of { need: 1, set } => set.iter().map(|&i| lens[i]).min(),
            _ => None,
        }
    }

    /// Cheap preconditions that must hold for the whole condition.
    pub fn preconditions(&self, mz: &mut bool, max: &mut Option<u64>) {
        match self {
            Cond::And(a, b) => {
                a.preconditions(mz, max);
                b.preconditions(mz, max);
            }
            Cond::Int { off: 0, width: 2, cmp: Cmp::Eq, val: 0x5A4D } => *mz = true,
            Cond::Size(Cmp::Lt, v) => *max = Some(max.map_or(*v, |m| m.min(*v))),
            Cond::Size(Cmp::Le, v) => {
                let v = v.saturating_add(1);
                *max = Some(max.map_or(v, |m| m.min(v)))
            }
            _ => {}
        }
    }
}

fn tokenize(s: &str) -> Result<Vec<String>, String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if matches!(c, b'(' | b')' | b',') {
            out.push((c as char).to_string());
            i += 1;
        } else if matches!(c, b'<' | b'>' | b'=' | b'!') {
            let two = b.get(i + 1) == Some(&b'=');
            let n = if two { 2 } else { 1 };
            out.push(s[i..i + n].to_string());
            i += n;
        } else if c == b'$' || c.is_ascii_alphanumeric() || c == b'_' {
            let st = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if c == b'$' && b.get(i) == Some(&b'*') {
                i += 1;
            }
            out.push(s[st..i].to_string());
        } else {
            return Err(format!("unsupported syntax near '{}'", s[i..].chars().take(20).collect::<String>()));
        }
    }
    Ok(out)
}

fn parse_num(t: &str) -> Option<u64> {
    let low = t.to_ascii_lowercase();
    if let Some(h) = low.strip_prefix("0x") {
        return u64::from_str_radix(h, 16).ok();
    }
    if let Some(n) = low.strip_suffix("kb") {
        return n.parse::<u64>().ok()?.checked_mul(1024);
    }
    if let Some(n) = low.strip_suffix("mb") {
        return n.parse::<u64>().ok()?.checked_mul(1024 * 1024);
    }
    low.parse().ok()
}

struct Parser<'a> {
    t: Vec<String>,
    i: usize,
    ids: &'a [String],
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> &str {
        self.t.get(self.i).map(|s| s.as_str()).unwrap_or("")
    }
    fn next(&mut self) -> Result<String, String> {
        let t = self.t.get(self.i).cloned().ok_or("unexpected end of condition")?;
        self.i += 1;
        Ok(t)
    }
    fn eat(&mut self, kw: &str) -> bool {
        let hit = self.peek().eq_ignore_ascii_case(kw);
        if hit {
            self.i += 1;
        }
        hit
    }
    fn expect(&mut self, kw: &str) -> Result<(), String> {
        if self.eat(kw) { Ok(()) } else { Err(format!("expected '{}' near '{}'", kw, self.peek())) }
    }
    fn cmp(&mut self) -> Result<Cmp, String> {
        Ok(match self.next()?.as_str() {
            "<" => Cmp::Lt,
            "<=" => Cmp::Le,
            ">" => Cmp::Gt,
            ">=" => Cmp::Ge,
            "==" => Cmp::Eq,
            "!=" => Cmp::Ne,
            o => return Err(format!("unsupported operator '{}'", o)),
        })
    }
    fn num(&mut self) -> Result<u64, String> {
        let t = self.next()?;
        parse_num(&t).ok_or(format!("unsupported operand '{}'", t))
    }
    fn id(&self, t: &str) -> Result<usize, String> {
        self.ids.iter().position(|x| x == t).ok_or(format!("unknown string '{}'", t))
    }
    fn or(&mut self) -> Result<Cond, String> {
        let mut l = self.and()?;
        while self.eat("or") {
            l = Cond::Or(Box::new(l), Box::new(self.and()?));
        }
        Ok(l)
    }
    fn and(&mut self) -> Result<Cond, String> {
        let mut l = self.unary()?;
        while self.eat("and") {
            l = Cond::And(Box::new(l), Box::new(self.unary()?));
        }
        Ok(l)
    }
    fn unary(&mut self) -> Result<Cond, String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("condition nested too deeply".into());
        }
        let r = if self.eat("not") { Cond::Not(Box::new(self.unary()?)) } else { self.atom()? };
        self.depth -= 1;
        Ok(r)
    }
    fn atom(&mut self) -> Result<Cond, String> {
        let t = self.next()?;
        if t == "(" {
            let c = self.or()?;
            self.expect(")")?;
            return Ok(c);
        }
        if t.starts_with('$') {
            return Ok(Cond::Of { need: 1, set: vec![self.id(&t)?] });
        }
        let low = t.to_ascii_lowercase();
        match low.as_str() {
            "filesize" => {
                let c = self.cmp()?;
                Ok(Cond::Size(c, self.num()?))
            }
            "uint8" | "uint16" | "uint32" => {
                let width = match low.as_str() { "uint8" => 1, "uint16" => 2, _ => 4 };
                self.expect("(")?;
                let off = usize::try_from(self.num()?).map_err(|e| e.to_string())?;
                self.expect(")")?;
                let cmp = self.cmp()?;
                Ok(Cond::Int { off, width, cmp, val: self.num()? })
            }
            q => {
                let all = q == "all";
                let n = match q {
                    "any" | "all" => 1,
                    _ => q.parse::<usize>().map_err(|_| format!("unsupported expression '{}'", t))?,
                };
                self.expect("of")?;
                let mut set = Vec::new();
                if self.eat("them") {
                    set.extend(0..self.ids.len());
                } else {
                    self.expect("(")?;
                    loop {
                        let item = self.next()?;
                        if !item.starts_with('$') {
                            return Err(format!("unsupported set item '{}'", item));
                        }
                        if let Some(p) = item.strip_suffix('*') {
                            set.extend((0..self.ids.len()).filter(|&i| self.ids[i].starts_with(p)));
                        } else {
                            set.push(self.id(&item)?);
                        }
                        if !self.eat(",") {
                            break;
                        }
                    }
                    self.expect(")")?;
                }
                set.sort_unstable();
                set.dedup();
                if set.is_empty() {
                    return Err("empty string set".into());
                }
                Ok(Cond::Of { need: if all { set.len() } else { n }, set })
            }
        }
    }
}

pub fn compile(src: &str, ids: &[String]) -> Result<Cond, String> {
    let mut p = Parser { t: tokenize(src)?, i: 0, ids, depth: 0 };
    let c = p.or()?;
    if p.i != p.t.len() {
        return Err(format!("unsupported syntax near '{}'", p.peek()));
    }
    Ok(c)
}
