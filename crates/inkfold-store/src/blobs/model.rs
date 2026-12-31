//! A disk in memory that keeps apart what was written and what was synced.
//!
//! Every call is one step. The process can stop at a step, a step can fail, and after a power cut each
//! change that was not synced survives or not, names and contents separately.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use crate::disk::{Disk, Names, NewFile, Stat};

#[derive(Clone, Copy, Default)]
pub enum Trouble {
    #[default]
    None,
    /// The step fails for want of space, and every step after it fails: the process is dead.
    StopAt(usize),
    /// Only this step fails, for want of space.
    FailAt(usize),
    /// The step, a sync, reports success and does nothing. As if the code had left it out.
    LieAt(usize),
}

#[derive(Clone)]
enum Node {
    /// For each name what it stood for since the last sync, the synced state first.
    Dir(BTreeMap<OsString, Vec<Option<usize>>>),
    File {
        data: Vec<u8>,
        synced: usize,
    },
}

struct State {
    nodes: Vec<Node>,
    trouble: Trouble,
    steps: Vec<&'static str>,
    replaced: usize,
}

#[derive(Clone)]
pub struct ModelDisk(Arc<Mutex<State>>);

/// When every file of the model was written.
pub fn written() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
}

impl ModelDisk {
    /// A disk on which only the directory `account` exists.
    pub fn new(account: &Path) -> Self {
        let mut nodes = Vec::new();
        for (index, name) in account.iter().enumerate() {
            nodes.push(Node::Dir([(name.to_owned(), vec![Some(index + 1)])].into()));
        }
        nodes.push(Node::Dir(BTreeMap::new()));
        Self::with(nodes)
    }

    fn with(nodes: Vec<Node>) -> Self {
        let state = State {
            nodes,
            trouble: Trouble::None,
            steps: Vec::new(),
            replaced: 0,
        };
        Self(Arc::new(Mutex::new(state)))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// A new process on the same disk, without a power cut. Its steps count from 0.
    pub fn restart(&self, trouble: Trouble) {
        let mut state = self.state();
        state.trouble = trouble;
        state.steps.clear();
    }

    pub fn steps(&self) -> Vec<&'static str> {
        self.state().steps.clone()
    }

    /// How often a rename replaced a file.
    pub fn replaced(&self) -> usize {
        self.state().replaced
    }

    /// A second disk with the same state, what is not synced included.
    pub fn copy(&self) -> Self {
        Self::with(self.state().nodes.clone())
    }

    /// What the disk holds after a power cut. `pick(n)` chooses below `n`; 0 is always "did not survive".
    pub fn power_cut(&self, mut pick: impl FnMut(usize) -> usize) -> Self {
        let mut nodes = self.state().nodes.clone();
        for node in &mut nodes {
            match node {
                Node::Dir(names) => {
                    for states in names.values_mut() {
                        *states = vec![states[pick(states.len())]];
                    }
                }
                Node::File { data, synced } => {
                    data.truncate(*synced + pick(data.len() - *synced + 1));
                    if pick(2) == 1 {
                        data[*synced..].fill(0); // the length survived and the bytes did not
                    }
                    *synced = data.len();
                }
            }
        }
        Self::with(nodes)
    }

    /// The paths of all files.
    pub fn files(&self) -> Vec<PathBuf> {
        let state = self.state();
        let mut files = Vec::new();
        let mut open = vec![(PathBuf::new(), 0)];
        while let Some((path, id)) = open.pop() {
            match &state.nodes[id] {
                Node::File { .. } => files.push(path),
                Node::Dir(names) => open.extend(
                    names
                        .iter()
                        .filter_map(|(name, states)| Some((path.join(name), live(states)?))),
                ),
            }
        }
        files.sort();
        files
    }

    fn step(&self, name: &'static str) -> (MutexGuard<'_, State>, io::Result<()>) {
        std::thread::yield_now();
        let mut state = self.state();
        let now = state.steps.len();
        state.steps.push(name);
        let result = match state.trouble {
            Trouble::StopAt(at) | Trouble::FailAt(at) if at == now => {
                Err(ErrorKind::StorageFull.into())
            }
            Trouble::StopAt(at) if at < now => Err(ErrorKind::Other.into()),
            _ => Ok(()),
        };
        (state, result)
    }
}

fn live(states: &[Option<usize>]) -> Option<usize> {
    states.last().copied().flatten()
}

impl State {
    fn find(&self, path: &Path) -> io::Result<usize> {
        path.iter().try_fold(0, |id, name| match &self.nodes[id] {
            Node::Dir(names) => names
                .get(name)
                .and_then(|states| live(states))
                .ok_or(ErrorKind::NotFound.into()),
            Node::File { .. } => Err(ErrorKind::NotADirectory.into()),
        })
    }

    fn set(&mut self, path: &Path, to: Option<usize>) -> io::Result<()> {
        let dir = self.find(path.parent().unwrap())?;
        let Node::Dir(names) = &mut self.nodes[dir] else {
            return Err(ErrorKind::NotADirectory.into());
        };
        names
            .entry(path.file_name().unwrap().to_owned())
            .or_insert_with(|| vec![None])
            .push(to);
        Ok(())
    }

    fn add(&mut self, path: &Path, node: Node) -> io::Result<usize> {
        if self.find(path).is_ok() {
            return Err(ErrorKind::AlreadyExists.into());
        }
        let id = self.nodes.len();
        self.set(path, Some(id))?;
        self.nodes.push(node);
        Ok(id)
    }

    fn lies(&self) -> bool {
        matches!(self.trouble, Trouble::LieAt(at) if self.steps.len().checked_sub(1) == Some(at))
    }
}

impl Disk for ModelDisk {
    fn make_dir(&self, dir: &Path) -> io::Result<()> {
        let (mut state, result) = self.step("make_dir");
        result?;
        state.add(dir, Node::Dir(BTreeMap::new())).map(|_| ())
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        let (mut state, result) = self.step("sync_dir");
        result?;
        let id = state.find(dir)?;
        if state.lies() {
            return Ok(());
        }
        let Node::Dir(names) = &mut state.nodes[id] else {
            return Err(ErrorKind::NotADirectory.into());
        };
        for states in names.values_mut() {
            *states = vec![live(states)];
        }
        Ok(())
    }

    fn create(&self, file: &Path) -> io::Result<Box<dyn NewFile>> {
        let (mut state, result) = self.step("create");
        result?;
        let id = state.add(
            file,
            Node::File {
                data: Vec::new(),
                synced: 0,
            },
        )?;
        Ok(Box::new(ModelFile {
            disk: self.clone(),
            id,
        }))
    }

    fn open(&self, file: &Path) -> io::Result<(u64, Box<dyn Read + Send>)> {
        let (state, result) = self.step("open");
        result?;
        match &state.nodes[state.find(file)?] {
            Node::File { data, .. } => {
                Ok((data.len() as u64, Box::new(io::Cursor::new(data.clone()))))
            }
            Node::Dir(_) => Err(ErrorKind::IsADirectory.into()),
        }
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let (mut state, result) = self.step("rename");
        result?;
        let id = state.find(from)?;
        state.replaced += usize::from(state.find(to).is_ok());
        state.set(to, Some(id))?;
        state.set(from, None)
    }

    fn remove(&self, file: &Path) -> io::Result<()> {
        let (mut state, result) = self.step("remove");
        result?;
        state.find(file)?;
        state.set(file, None)
    }

    fn stat(&self, path: &Path) -> io::Result<Stat> {
        let (state, result) = self.step("stat");
        result?;
        let is_dir = matches!(state.nodes[state.find(path)?], Node::Dir(_));
        Ok(Stat {
            is_dir,
            is_file: !is_dir,
            modified: written(),
        })
    }

    fn list(&self, dir: &Path) -> io::Result<Names> {
        let (state, result) = self.step("list");
        result?;
        let Node::Dir(names) = &state.nodes[state.find(dir)?] else {
            return Err(ErrorKind::NotADirectory.into());
        };
        let names: Vec<_> = names
            .iter()
            .filter(|(_, s)| live(s).is_some())
            .map(|(name, _)| Ok(name.clone()))
            .collect();
        Ok(Box::new(names.into_iter()))
    }
}

struct ModelFile {
    disk: ModelDisk,
    id: usize,
}

impl NewFile for ModelFile {
    /// A write that is cut short leaves half of its bytes.
    fn write(&mut self, piece: &[u8]) -> io::Result<()> {
        let (mut state, result) = self.disk.step("write");
        let written = match &result {
            Ok(()) => piece.len(),
            Err(error) if error.kind() == ErrorKind::StorageFull => piece.len() / 2,
            Err(_) => 0,
        };
        if let Node::File { data, .. } = &mut state.nodes[self.id] {
            data.extend_from_slice(&piece[..written]);
        }
        result
    }

    fn sync(&self) -> io::Result<()> {
        let (mut state, result) = self.disk.step("sync_file");
        result?;
        let lies = state.lies();
        if let Node::File { data, synced } = &mut state.nodes[self.id]
            && !lies
        {
            *synced = data.len();
        }
        Ok(())
    }
}
