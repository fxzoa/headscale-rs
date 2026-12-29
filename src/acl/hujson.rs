/// Strips `//` line comments, `/* ... */` block comments, and trailing commas
/// outside JSON string literals so Tailscale HuJSON policies parse cleanly.
pub fn strip_hujson(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut no_comments = Vec::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;

    while i < len {
        let c = chars[i];
        if in_string {
            no_comments.push(c);
            if c == '\\' && i + 1 < len {
                i += 1;
                no_comments.push(chars[i]);
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if c == '"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
        } else if c == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < len && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(len);
        } else {
            no_comments.push(c);
            i += 1;
        }
    }

    // Second pass: remove trailing commas before '}' or ']' outside strings
    let nlen = no_comments.len();
    let mut out = String::with_capacity(input.len());
    let mut j = 0;
    in_string = false;

    while j < nlen {
        let c = no_comments[j];
        if in_string {
            out.push(c);
            if c == '\\' && j + 1 < nlen {
                j += 1;
                out.push(no_comments[j]);
            } else if c == '"' {
                in_string = false;
            }
            j += 1;
            continue;
        }

        if c == '"' {
            in_string = true;
            out.push('"');
            j += 1;
        } else if c == ',' {
            let mut look = j + 1;
            while look < nlen && no_comments[look].is_whitespace() {
                look += 1;
            }
            if look < nlen && (no_comments[look] == '}' || no_comments[look] == ']') {
                j += 1;
            } else {
                out.push(',');
                j += 1;
            }
        } else {
            out.push(c);
            j += 1;
        }
    }

    out
}
