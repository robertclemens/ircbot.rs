//! Fixed-size secret buffers: heap-pinned, mlock'd where the OS allows it,
//! and wiped on drop.
//!
//! The C bot mlock'd its whole state and cleansed the key material by hand.
//! Here each long-lived secret (identity key, startup password, hub session
//! key) sits in its own [`Locked`] buffer: the heap address never moves, so
//! the lock covers it for its whole life and no stale copy is left behind by
//! a move.  Locking is best-effort (RLIMIT_MEMLOCK); root can still read
//! process memory -- see docs/admin_cmd_encryption.md.

use zeroize::Zeroize;

pub struct Locked<const N: usize> {
    // Declared first so it drops first: unlock, then the wiped buffer is freed.
    _guard: Option<region::LockGuard>,
    buf: Box<[u8]>,
    offset: usize,
}

impl<const N: usize> Locked<N> {
    pub fn new() -> Self {
        Self::allocate(vec![0; N].into_boxed_slice(), 0)
    }

    /// Give the secret exclusive use of the pages covered by its lock.
    #[cfg(not(miri))]
    pub fn new_isolated() -> Self {
        let page = region::page::size();
        let buf = vec![0; N.next_multiple_of(page) + page - 1].into_boxed_slice();
        let offset = buf.as_ptr().align_offset(page);
        Self::allocate(buf, offset)
    }

    #[cfg(miri)]
    pub fn new_isolated() -> Self {
        Self::new()
    }

    fn allocate(buf: Box<[u8]>, offset: usize) -> Self {
        let mut locked = Self {
            _guard: None,
            buf,
            offset,
        };
        locked.relock();
        locked
    }

    /// Restore the memory lock in a daemon child after fork.
    #[cfg(not(miri))]
    pub fn relock(&mut self) {
        self._guard = None;
        self._guard = region::lock(self.get().as_ptr(), N).ok();
    }

    #[cfg(miri)]
    pub fn relock(&mut self) {}

    pub fn is_locked(&self) -> bool {
        self._guard.is_some()
    }

    pub fn get(&self) -> &[u8; N] {
        self.buf[self.offset..self.offset + N].try_into().unwrap()
    }

    pub fn set(&mut self, src: &[u8; N]) {
        self.as_mut_bytes().copy_from_slice(src);
    }

    pub fn set_bytes(&mut self, src: &[u8]) {
        self.wipe();
        self.as_mut_bytes()[..src.len()].copy_from_slice(src);
    }

    pub fn as_bytes(&self) -> &[u8] {
        let buf = self.get();
        let n = buf.iter().position(|&b| b == 0).unwrap_or(N);
        &buf[..n]
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        (&mut self.buf[self.offset..self.offset + N])
            .try_into()
            .unwrap()
    }

    pub fn wipe(&mut self) {
        self.as_mut_bytes().zeroize();
    }

    pub fn is_zero(&self) -> bool {
        self.get().iter().all(|&b| b == 0)
    }

    /// NUL-terminated text stored in the buffer (the startup password), cut at a
    /// character so [`Locked::as_str`] always reads it back whole.
    pub fn set_str(&mut self, s: &str) {
        self.wipe();
        let mut n = s.len().min(N.saturating_sub(1));
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
        self.as_mut_bytes()[..n].copy_from_slice(&s.as_bytes()[..n]);
    }

    /// The stored text read in place: no copy of the secret is made (2.5.6;
    /// it was a wiped-on-drop String per use).
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl<const N: usize> Default for Locked<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        self.as_mut_bytes().zeroize();
    }
}

#[derive(Debug)]
pub enum InputError {
    Long,
    Invalid,
    End,
    Io(nix::errno::Errno),
}

pub fn valid_input(bytes: &[u8], legacy: bool) -> bool {
    bytes
        .iter()
        .all(|&b| b != 0 && (legacy || (0x20..=0x7e).contains(&b)))
}

/// Read directly into the caller's buffer, with one byte reserved for NUL.
/// Every prompt uses unbuffered fd reads so stdin never reads ahead.
pub(crate) fn read_input(buf: &mut [u8], legacy: bool) -> Result<usize, InputError> {
    use nix::errno::Errno;
    use std::os::fd::AsFd;
    use zeroize::Zeroizing;

    let stdin = std::io::stdin();
    let mut used = 0;
    let mut any = false;
    let mut cr = false;
    let mut invalid = false;
    let mut long = false;
    let mut scratch = Zeroizing::new([0u8; 1]);
    let mut push = |byte| {
        if used < buf.len() - 1 {
            buf[used] = byte;
            used += 1;
        } else {
            long = true;
        }
    };
    loop {
        match nix::unistd::read(stdin.as_fd(), &mut scratch[..]) {
            Ok(0) => {
                if !any {
                    return Err(InputError::End);
                }
                if cr {
                    if legacy {
                        push(b'\r');
                    } else {
                        invalid = true;
                    }
                }
                break;
            }
            Ok(_) => {
                any = true;
                if scratch[0] == b'\n' {
                    break;
                }
                if cr {
                    if legacy {
                        push(b'\r');
                    } else {
                        invalid = true;
                    }
                }
                cr = scratch[0] == b'\r';
                if !cr {
                    invalid |= !valid_input(&scratch[..], legacy);
                    push(scratch[0]);
                }
            }
            Err(Errno::EINTR) => {}
            Err(err) => return Err(InputError::Io(err)),
        }
    }
    if invalid {
        return Err(InputError::Invalid);
    }
    if long {
        return Err(InputError::Long);
    }
    buf[used] = 0;
    Ok(used)
}

pub(crate) fn stdin_answer(cap: usize) -> Result<zeroize::Zeroizing<String>, InputError> {
    let mut buf = zeroize::Zeroizing::new(vec![0; cap.max(1)]);
    let used = read_input(&mut buf, false)?;
    buf.truncate(used);
    let line = String::from_utf8(std::mem::take(&mut *buf)).expect("ASCII input");
    Ok(zeroize::Zeroizing::new(line))
}

use nix::sys::termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr};
use std::io;
use std::os::fd::AsFd;

struct EchoGuard {
    saved: Termios,
    action: SetArg,
    active: bool,
}

impl EchoGuard {
    fn restore(&mut self) -> nix::Result<()> {
        tcsetattr(io::stdin().as_fd(), self.action, &self.saved)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.restore();
        }
    }
}

pub fn hidden_line<const N: usize>(legacy: bool) -> Result<Locked<N>, InputError> {
    let stdin = io::stdin();
    let mut line = Locked::new_isolated();
    let saved = match tcgetattr(stdin.as_fd()) {
        Ok(t) => t,
        Err(nix::errno::Errno::ENOTTY) => {
            read_input(line.as_mut_bytes(), legacy)?;
            return Ok(line);
        }
        Err(e) => return Err(InputError::Io(e)),
    };
    let mut noecho = saved.clone();
    noecho
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ECHONL);
    let action = SetArg::TCSANOW;
    let mut guard = EchoGuard {
        saved,
        action,
        active: true,
    };
    tcsetattr(stdin.as_fd(), action, &noecho).map_err(InputError::Io)?;
    let applied = tcgetattr(stdin.as_fd()).map_err(InputError::Io)?;
    if applied
        .local_flags
        .intersects(LocalFlags::ECHO | LocalFlags::ECHONL)
    {
        return Err(InputError::Io(nix::errno::Errno::EIO));
    }
    let read = read_input(line.as_mut_bytes(), legacy);
    guard.restore().map_err(InputError::Io)?;
    read?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_str_cuts_at_a_character_and_as_str_reads_it_in_place() {
        let mut l: Locked<6> = Locked::new();
        l.set_str("abcd\u{e9}"); // 4 + 2 bytes: 5 fit, the é would split
        assert_eq!(l.as_str(), "abcd");
        l.set_str("pw");
        assert_eq!(l.as_str(), "pw");
        assert!(l.get()[2..].iter().all(|&b| b == 0));
    }
}
