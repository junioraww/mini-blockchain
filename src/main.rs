use sha2::{Sha256, Digest};
use chrono::Utc;
use std::io::{self, Write, Read};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::path::Path;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{SigningKey, VerifyingKey, Signature, Verifier, Signer};
use rand::RngCore;
use rand::Rng;
use serde::{Serialize, Deserialize};
use hex;

fn sha256(data: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Wallet {
    public_key_hex: String,
    secret_key_hex: String,
}

impl Wallet {
    fn generate() -> Self { // Генерирует новую пару ключей (ed25519)
        let mut rng = rand::thread_rng();
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        let signing_key = SigningKey::from_bytes(&secret);
        let verifying_key = signing_key.verifying_key();
        Wallet {
            public_key_hex: hex::encode(verifying_key.to_bytes()),
            secret_key_hex: hex::encode(signing_key.to_bytes()),
        }
    }

    // Загружает кошелёк из файла, если он существует, иначе создаёт новый и сохраняет
    fn load_or_create() -> Self {
        let path = "wallet.json";
        if Path::new(path).exists() {
            let data = std::fs::read_to_string(path).expect("Не удалось прочитать wallet.json");
            serde_json::from_str(&data).expect("Ошибка парсинга wallet.json")
        } else {
            let wallet = Wallet::generate();
            wallet.save();
            wallet
        }
    }

    fn save(&self) {
        let data = serde_json::to_string_pretty(self).expect("Ошибка сериализации кошелька");
        std::fs::write("wallet.json", data).expect("Не удалось сохранить wallet.json");
    }

    // Получить SigningKey из hex
    fn signing_key(&self) -> SigningKey {
        let bytes = hex::decode(&self.secret_key_hex).expect("Неверный формат секретного ключа");
        SigningKey::from_bytes(&bytes.try_into().expect("Неверная длина секретного ключа"))
    }

    // Получить VerifyingKey из hex
    fn _verifying_key(&self) -> VerifyingKey {
        let bytes = hex::decode(&self.public_key_hex).expect("Неверный формат публичного ключа");
        VerifyingKey::from_bytes(&bytes.try_into().expect("Неверная длина публичного ключа"))
            .expect("Неверный публичный ключ")
    }

    fn address(&self) -> String { // Вычислить адрес из публичного ключа (SHA-256)
        sha256(&self.public_key_hex)
    }
}

fn address_from_public_key_hex(pub_hex: &str) -> String {
    sha256(pub_hex)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Transaction {
    pub_key: String,        // публичный ключ отправителя (hex)
    to: String,             // публичный ключ получателя (hex)
    amount: f64,
    signature: String,      // подпись (hex)
}

impl Transaction {
    /// Создаёт новую транзакцию и подписывает её
    fn new(signing_key: &SigningKey, to_pub_hex: &str, amount: f64) -> Self {
        let pub_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let mut tx = Transaction {
            pub_key: pub_key_hex.clone(),
            to: to_pub_hex.to_string(),
            amount,
            signature: String::new(),
        };
        // Подписываем хеш данных транзакции
        let data = tx.data_to_sign();
        let signature = signing_key.sign(data.as_bytes());
        tx.signature = hex::encode(signature.to_bytes());
        tx
    }

    /// Данные для подписи (сериализация без поля signature)
    fn data_to_sign(&self) -> String {
        format!("{}{}{}", self.pub_key, self.to, self.amount)
    }

    /// Проверяет подпись транзакции
    fn verify_signature(&self) -> bool {
        let pub_bytes = hex::decode(&self.pub_key).expect("Неверный формат публичного ключа");
        let pub_key = VerifyingKey::from_bytes(
            &pub_bytes.try_into().expect("Неверная длина публичного ключа")
        ).expect("Неверный публичный ключ");
        let sig_bytes = hex::decode(&self.signature).expect("Неверный формат подписи");
        let sig_array: [u8; 64] = sig_bytes.try_into().expect("Неверная длина подписи");
        let signature = Signature::from_bytes(&sig_array);
        let data = self.data_to_sign();
        pub_key.verify(data.as_bytes(), &signature).is_ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Block {
    index: u64,
    timestamp: i64,
    transactions: Vec<Transaction>,
    previous_hash: String,
    hash: String,
    nonce: u64,
}

impl Block {
    /// Создаёт новый блок (без хеша, будет вычислен при майнинге)
    fn new(index: u64, transactions: Vec<Transaction>, previous_hash: &str) -> Self {
        Block {
            index,
            timestamp: Utc::now().timestamp(),
            transactions,
            previous_hash: previous_hash.to_string(),
            hash: String::new(),
            nonce: 0,
        }
    }

    /// Вычисляет хеш блока с учётом текущего nonce
    fn calculate_hash(&self) -> String {
        let data = format!(
            "{}{}{:?}{}{}",
            self.index,
            self.timestamp,
            self.transactions,
            self.previous_hash,
            self.nonce
        );
        sha256(&data)
    }

    /// Майнит блок, перебирая nonce
    fn mine_block(&mut self, difficulty: usize) {
        let target = "0".repeat(difficulty);
        while !self.calculate_hash().starts_with(&target) {
            self.nonce += 1;
        }
        self.hash = self.calculate_hash();
        println!("⛏️  Блок {} замайнен: nonce = {}, хеш = {}", self.index, self.nonce, self.hash);
    }

    /// Проверяет, что хеш корректен и удовлетворяет сложности
    fn is_valid(&self, difficulty: usize) -> bool {
        let target = "0".repeat(difficulty);
        self.hash == self.calculate_hash() && self.hash.starts_with(&target)
    }
}

#[derive(Serialize, Deserialize)]
struct Blockchain {
    chain: Vec<Block>,
    difficulty: usize,
    pending_transactions: Vec<Transaction>,
    mining_reward: f64,
}

impl Blockchain {
    // Создаёт новый блокчейн с генезис-блоком
    fn new(difficulty: usize) -> Self {
        let mut bc = Blockchain {
            chain: Vec::new(),
            difficulty,
            pending_transactions: Vec::new(),
            mining_reward: 10.0,
        };
        let genesis = Block::new(0, vec![], "0");
        bc.chain.push(genesis);
        let mut genesis = bc.chain[0].clone();
        genesis.hash = genesis.calculate_hash();
        bc.chain[0] = genesis;
        bc
    }

    // Загружает блокчейн из файла, если он существует, иначе создаёт новый
    fn load_or_create(difficulty: usize) -> Self {
        let path = "blockchain.json";
        if Path::new(path).exists() {
            let data = std::fs::read_to_string(path).expect("Не удалось прочитать blockchain.json");
            let bc: Blockchain = serde_json::from_str(&data).expect("Ошибка парсинга blockchain.json");
            println!("📂 Загружена цепочка из файла ({} блоков)", bc.chain.len());
            bc
        } else {
            println!("🆕 Создан новый блокчейн");
            Blockchain::new(difficulty)
        }
    }

    // Сохраняет блокчейн в файл
    fn save(&self) {
        let data = serde_json::to_string_pretty(self).expect("Ошибка сериализации блокчейна");
        std::fs::write("blockchain.json", data).expect("Не удалось сохранить blockchain.json");
    }

    // Добавляет транзакцию в пул (с проверкой подписи и баланса)
    fn add_transaction(&mut self, tx: Transaction, _wallet: &Wallet) -> bool {
        // Проверяем подпись
        if !tx.verify_signature() {
            println!("❌ Неверная подпись транзакции");
            return false;
        }
        // Проверяем баланс
        let from_addr = address_from_public_key_hex(&tx.pub_key);
        let balance = self.get_balance(&from_addr);
        if balance < tx.amount {
            println!("❌ Недостаточно средств! Баланс: {:.2}, запрошено: {:.2}", balance, tx.amount);
            return false;
        }
        // Проверяем, что отправитель не пытается отправить самому себе
        if tx.pub_key == tx.to {
            println!("❌ Отправка самому себе запрещена");
            return false;
        }
        // Добавляем в пул
        self.pending_transactions.push(tx);
        println!("✅ Транзакция добавлена в пул");
        true
    }

    // Майнит блок с текущим пулом транзакций
    fn mine_pending_transactions(&mut self, miner_addr: &str) {
        // Собираем транзакции из пула
        let mut block_transactions = self.pending_transactions.clone();
        // Добавляем транзакцию-награду (от system к майнеру)
        let reward_tx = Transaction {
            pub_key: "system".to_string(),
            to: miner_addr.to_string(),
            amount: self.mining_reward,
            signature: "".to_string(),
        };
        block_transactions.push(reward_tx);

        let last_block = self.chain.last().unwrap();
        let mut new_block = Block::new(
            last_block.index + 1,
            block_transactions,
            &last_block.hash,
        );
        new_block.mine_block(self.difficulty);

        // Проверяем, что блок валиден
        if !new_block.is_valid(self.difficulty) {
            println!("❌ Ошибка майнинга: блок невалиден");
            return;
        }

        // Добавляем блок в цепочку
        self.chain.push(new_block);
        // Очищаем пул
        self.pending_transactions.clear();
        // Сохраняем цепочку на диск
        self.save();
        println!("🎉 Блок {} добавлен в цепочку", self.chain.last().unwrap().index);
    }

    // Получить баланс адреса (адрес – это hex-хеш публичного ключа)
    fn get_balance(&self, address: &str) -> f64 {
        let mut balance = 0.0;
        for block in &self.chain {
            for tx in &block.transactions {
                if tx.pub_key == "system" {
                    if address == tx.to {
                        balance += tx.amount;
                    }
                } else {
                    let from_addr = address_from_public_key_hex(&tx.pub_key);
                    if from_addr == address {
                        balance -= tx.amount;
                    }
                    let to_addr = address_from_public_key_hex(&tx.to);
                    if to_addr == address {
                        balance += tx.amount;
                    }
                }
            }
        }
        balance
    }

    // Проверяет целостность всей цепочки
    fn is_chain_valid(&self) -> bool {
        for i in 1..self.chain.len() {
            let current = &self.chain[i];
            let previous = &self.chain[i - 1];
            if !current.is_valid(self.difficulty) {
                println!("❌ Блок {} невалиден (хеш или PoW)", i);
                return false;
            }
            if current.previous_hash != previous.hash {
                println!("❌ Блок {} ссылается на неверный предыдущий хеш", i);
                return false;
            }
            // Проверяем подписи всех транзакций (кроме system)
            for tx in &current.transactions {
                if tx.pub_key != "system" && !tx.verify_signature() {
                    println!("❌ Транзакция в блоке {} имеет неверную подпись", i);
                    return false;
                }
            }
        }
        // Проверяем генезис
        if self.chain[0].hash != self.chain[0].calculate_hash() {
            println!("❌ Генезис-блок имеет неверный хеш");
            return false;
        }
        true
    }

    // Заменяет цепочку на переданную, если она длиннее и валидна
    fn replace_chain(&mut self, new_chain: Vec<Block>) -> bool {
        if new_chain.len() <= self.chain.len() {
            return false;
        }
        // Проверяем валидность новой цепочки
        let temp_bc = Blockchain {
            chain: new_chain.clone(),
            difficulty: self.difficulty,
            pending_transactions: self.pending_transactions.clone(),
            mining_reward: self.mining_reward,
        };
        if !temp_bc.is_chain_valid() {
            println!("❌ Полученная цепочка невалидна, отклонена");
            return false;
        }
        // Заменяем
        self.chain = new_chain;
        self.save();
        println!("🔄 Цепочка обновлена до {} блоков", self.chain.len());
        true
    }

    // Возвращает последний блок
    fn last_block(&self) -> &Block {
        self.chain.last().unwrap()
    }

    // Возвращает все транзакции (для синхронизации)
    fn _get_pending_transactions(&self) -> &Vec<Transaction> {
        &self.pending_transactions
    }

    // Добавляет чужие транзакции в пул (с проверкой)
    fn merge_pending_transactions(&mut self, txs: &[Transaction], _wallet: &Wallet) {
        for tx in txs {
            if tx.pub_key == "system" {
                continue;
            }
            // Проверяем, нет ли уже такой транзакции в пуле или в цепочке
            let exists_in_chain = self.chain.iter().any(|b| b.transactions.contains(tx));
            let exists_in_pool = self.pending_transactions.contains(tx);
            if !exists_in_chain && !exists_in_pool {
                if tx.verify_signature() {
                    let from_addr = address_from_public_key_hex(&tx.pub_key);
                    if self.get_balance(&from_addr) >= tx.amount {
                        self.pending_transactions.push(tx.clone());
                        println!("➕ Добавлена транзакция из сети");
                    }
                }
            }
        }
    }
}

/// Обработка входящих соединений (TCP-сервер)
fn handle_client(mut stream: TcpStream, blockchain: Arc<Mutex<Blockchain>>, wallet: Arc<Mutex<Wallet>>) {
    let mut buffer = [0; 4096];

    match stream.read(&mut buffer) {
        Ok(0) => return,
        Ok(n) => {
            let request = String::from_utf8_lossy(&buffer[..n]);
            // Берём только первую строку
            if let Some(line) = request.lines().next() {
                let response = process_request(line, &blockchain, &wallet);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(b"\n");
            }
        }
        Err(e) => eprintln!("Ошибка чтения: {}", e),
    }
}

fn process_request(request: &str, blockchain: &Arc<Mutex<Blockchain>>, wallet: &Arc<Mutex<Wallet>>) -> String {
    let parts: Vec<&str> = request.split_whitespace().collect();
    if parts.is_empty() {
        return "ERROR: пустая команда".to_string();
    }

    match parts[0] {
        "get_chain" => {
            let bc = blockchain.lock().unwrap();
            serde_json::to_string(&bc.chain).unwrap_or_else(|_| "ERROR: сериализация".to_string())
        }
        "get_pending" => {
            let bc = blockchain.lock().unwrap();
            serde_json::to_string(&bc.pending_transactions).unwrap_or_else(|_| "ERROR".to_string())
        }
        "submit_transaction" => {
            if parts.len() < 2 {
                return "ERROR: требуется JSON транзакции".to_string();
            }
            let json = parts[1..].join(" ");
            let tx: Transaction = match serde_json::from_str(&json) {
                Ok(t) => t,
                Err(e) => return format!("ERROR: неверный JSON: {}", e),
            };
            let mut bc = blockchain.lock().unwrap();
            let wallet_guard = wallet.lock().unwrap();
            if bc.add_transaction(tx, &wallet_guard) {
                bc.save();
                "OK: транзакция принята".to_string()
            } else {
                "ERROR: транзакция отклонена".to_string()
            }
        }
        "submit_block" => {
            if parts.len() < 2 {
                return "ERROR: требуется JSON блока".to_string();
            }
            let json = parts[1..].join(" ");
            let block: Block = match serde_json::from_str(&json) {
                Ok(b) => b,
                Err(e) => return format!("ERROR: неверный JSON блока: {}", e),
            };
            let mut bc = blockchain.lock().unwrap();
            if block.index == bc.last_block().index + 1 && block.previous_hash == bc.last_block().hash {
                if block.is_valid(bc.difficulty) {
                    let mut all_valid = true;
                    for tx in &block.transactions {
                        if tx.pub_key != "system" && !tx.verify_signature() {
                            all_valid = false;
                            break;
                        }
                    }
                    if all_valid {
                        // Сначала собираем подписи транзакций, которые нужно удалить из пула
                        let tx_to_remove: Vec<Transaction> = block.transactions
                        .iter()
                        .filter(|tx| tx.pub_key != "system")
                        .cloned()
                        .collect();
                        bc.chain.push(block);
                        // Удаляем эти транзакции из пула
                        for tx in tx_to_remove {
                            bc.pending_transactions.retain(|t| t != &tx);
                        }
                        bc.save();
                        return "OK: блок принят".to_string();
                    } else {
                        return "ERROR: неверные подписи в блоке".to_string();
                    }
                } else {
                    return "ERROR: блок не прошёл PoW".to_string();
                }
            } else {
                return "ERROR: блок не следует за последним".to_string();
            }
        }
        _ => "ERROR: неизвестная команда".to_string(),
    }
}

fn start_server(port: u16, blockchain: Arc<Mutex<Blockchain>>, wallet: Arc<Mutex<Wallet>>) {
    let addr = format!("0.0.0.0:{}", port);
    let listener = TcpListener::bind(&addr).expect("Не удалось запустить сервер");
    println!("🌐 Сервер запущен на {}", addr);
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let bc = blockchain.clone();
                let w = wallet.clone();
                thread::spawn(move || {
                    handle_client(stream, bc, w);
                });
            }
            Err(e) => {
                eprintln!("Ошибка соединения: {}", e);
            }
        }
    }
}

fn sync_with_peer(peer_addr: &str, blockchain: &Arc<Mutex<Blockchain>>, wallet: &Arc<Mutex<Wallet>>) {
    let mut stream = match TcpStream::connect(peer_addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("❌ Не удалось подключиться к пиру {}: {}", peer_addr, e);
            return;
        }
    };

    if let Err(e) = stream.write_all(b"get_chain\n") {
        eprintln!("❌ Ошибка отправки get_chain: {}", e);
        return;
    }

    let mut buffer = String::new();
    if let Err(e) = stream.read_to_string(&mut buffer) {
        eprintln!("❌ Ошибка чтения цепочки: {}", e);
        return;
    }

    let chain: Vec<Block> = match serde_json::from_str(&buffer.trim()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("❌ Ошибка парсинга цепочки: {}", e);
            return;
        }
    };

    {
        let mut bc = blockchain.lock().unwrap();
        if chain.len() > bc.chain.len() {
            if bc.replace_chain(chain) {
                println!("✅ Цепочка синхронизирована с пиром");
            }
        }
    }

    let mut stream = match TcpStream::connect(peer_addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("❌ Не удалось подключиться для get_pending: {}", e);
            return;
        }
    };
    if let Err(e) = stream.write_all(b"get_pending\n") {
        eprintln!("❌ Ошибка отправки get_pending: {}", e);
        return;
    }

    let mut buffer = String::new();
    if let Err(e) = stream.read_to_string(&mut buffer) {
        eprintln!("❌ Ошибка чтения pending: {}", e);
        return;
    }

    let pending: Vec<Transaction> = match serde_json::from_str(&buffer.trim()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("❌ Ошибка парсинга pending: {}", e);
            return;
        }
    };
    {
        let mut bc = blockchain.lock().unwrap();
        let wallet_guard = wallet.lock().unwrap();
        bc.merge_pending_transactions(&pending, &wallet_guard);
        bc.save();
    }
}

fn main() {
    let wallet = Arc::new(Mutex::new(Wallet::load_or_create()));
    let wallet_guard = wallet.lock().unwrap();
    let my_address = wallet_guard.address();
    println!("👛 Мой адрес: {}", my_address);
    println!("🔑 Публичный ключ: {}", wallet_guard.public_key_hex);
    drop(wallet_guard);

    let difficulty = 4;
    let blockchain = Arc::new(Mutex::new(Blockchain::load_or_create(difficulty)));

    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "--peer" {
        if args.len() > 2 {
            let peer = &args[2];
            println!("🔄 Синхронизация с пиром {}...", peer);
            sync_with_peer(peer, &blockchain, &wallet);
        } else {
            println!("⚠️  Укажите адрес пира после --peer");
        }
    }

    let args: Vec<String> = std::env::args().collect();
    let mut server_port: u16 = 8080;
    let mut random_port = true;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                if i + 1 < args.len() {
                    server_port = args[i+1].parse().expect("Неверный номер порта");
                    random_port = false;
                    i += 2;
                } else {
                    panic!("--port требует значение");
                }
            }
            "--peer" => {
                i += 2;
            }
            _ => { i += 1; }
        }
    }

    if random_port {
        let mut rng = rand::thread_rng();
        server_port = rng.gen_range(1024..=55365);
        println!("🎲 Выбран порт: {}", server_port);
    }

    let bc_server = blockchain.clone();
    let wallet_server = wallet.clone();
    thread::spawn(move || {
        start_server(server_port, bc_server, wallet_server);
    });

    println!("\nМини-блокчейн на Rust");
    println!("Доступные команды:");
    println!("  balance              - показать текущий баланс");
    println!("  balance <адрес>      - показать баланс адреса");
    println!("  tx <адрес> <сумма>   - отправить транзакцию (подписывается моим ключом)");
    println!("  mine                 - замайнить блок (награда идёт на текущий адрес)");
    println!("  print                - показать всю цепочку");
    println!("  valid                - проверить целостность цепочки");
    println!("  sync <адрес:порт>    - синхронизироваться с узлом");
    println!("  peers                - показать список пиров (заглушка)");
    println!("  exit                 - выйти");

    loop {
        print!("> ");
        io::stdout().flush().unwrap();
        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_err() {
            break;
        }
        let parts: Vec<&str> = input.trim().split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        match parts[0] {
            "balance" => {
                let addr = if parts.len() > 1 { parts[1] } else { &my_address };
                let bc = blockchain.lock().unwrap();
                let bal = bc.get_balance(addr);
                println!("Баланс {}: {:.2}", addr, bal);
            }
            "tx" => {
                if parts.len() < 3 {
                    println!("Использование: tx <адрес_получателя> <сумма>");
                    continue;
                }
                let to_addr = parts[1];
                let amount: f64 = match parts[2].parse() {
                    Ok(v) => v,
                    Err(_) => {
                        println!("Неверная сумма");
                        continue;
                    }
                };
                if amount <= 0.0 {
                    println!("Сумма должна быть положительной");
                    continue;
                }
                let wallet_guard = wallet.lock().unwrap();
                let signing_key = wallet_guard.signing_key();
                let tx = Transaction::new(&signing_key, to_addr, amount);
                drop(wallet_guard);

                let mut bc = blockchain.lock().unwrap();
                let w = wallet.lock().unwrap();
                if bc.add_transaction(tx, &w) {
                    bc.save();
                }
            }
            "mine" => {
                let mut bc = blockchain.lock().unwrap();
                bc.mine_pending_transactions(&my_address);
            }
            "print" => {
                let bc = blockchain.lock().unwrap();
                for block in &bc.chain {
                    println!("--- Блок {} ---", block.index);
                    println!("Временная метка: {}", block.timestamp);
                    println!("Предыдущий хеш: {}", block.previous_hash);
                    println!("Хеш: {}", block.hash);
                    println!("Nonce: {}", block.nonce);
                    println!("Транзакции:");
                    for tx in &block.transactions {
                        if tx.pub_key == "system" {
                            println!("  [СИСТЕМА] -> {} : {:.2}", tx.to, tx.amount);
                        } else {
                            let from_addr = address_from_public_key_hex(&tx.pub_key);
                            let to_addr = address_from_public_key_hex(&tx.to);
                            println!("  {} -> {} : {:.2}", from_addr, to_addr, tx.amount);
                        }
                    }
                    println!();
                }
            }
            "valid" => {
                let bc = blockchain.lock().unwrap();
                if bc.is_chain_valid() {
                    println!("✅ Цепочка валидна.");
                } else {
                    println!("❌ Цепочка невалидна!");
                }
            }
            "sync" => {
                if parts.len() < 2 {
                    println!("Укажите адрес пира (например, 127.0.0.1:8081)");
                    continue;
                }
                let peer = parts[1];
                sync_with_peer(peer, &blockchain, &wallet);
            }
            "peers" => {
                println!("(Функция списка пиров не реализована)");
            }
            "exit" => break,
            _ => println!("Неизвестная команда. Введите help для списка."),
        }
    }
}
