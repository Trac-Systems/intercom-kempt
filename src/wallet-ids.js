// Known wallet browser extensions (official store IDs) and desktop wallets. Sources: docs/COVERAGE.md section 8
// (vendor listings). A wallet-like name with an ID that is not listed here is worth a warning, never proof.

export const WALLET_EXTENSIONS = [
  { name: 'MetaMask', ids: ['nkbihfbeogaeaoehlefnkodbefgpgknn', 'ejbalbakoplchlghecdalmeeeajnimhm'], gecko: ['webextension@metamask.io'], match: /\bmeta\s*mask\b/iu },
  { name: 'Phantom', ids: ['bfnaelmomeimhlpmgjnjophhpkkoljpa'], match: /\bphantom\b/iu },
  { name: 'Rabby', ids: ['acmacodkjbdgmoleebolmdjonilkdbch'], match: /\brabby\b/iu },
  { name: 'UniSat', ids: ['ppbibelpcjmhbdihakflkdcoccbgbkpo'], match: /\bunisat\b/iu },
  { name: 'Xverse', ids: ['idnnbdplmphpflfnlkomgpfbpcgelopg'], match: /\bxverse\b/iu },
  { name: 'Leather', ids: ['ldinpeekobnhjjdofggfgjlcehhmanlj'], match: /\bleather\b|\bhiro wallet\b/iu },
  { name: 'TAP Wallet', ids: ['blcaacmeglnfblclocdgaomhopnfobof'], match: /\btap wallet\b/iu },
  { name: 'Coinbase Wallet', ids: ['hnfanknocfeofbddgcijnmhnfnkdnaad'], match: /\bcoinbase wallet\b/iu },
  { name: 'Trust Wallet', ids: ['egjidjbpglichdcondbcbdnbeeppgdph'], match: /\btrust wallet\b/iu },
  { name: 'OKX Wallet', ids: ['mcohilncbfahbmgdjkbpemcciiolgcge'], match: /\bokx wallet\b/iu },
  { name: 'Keplr', ids: ['dmkamcknogkgcdfhhbddcghachkejeap'], match: /\bkeplr\b/iu },
  { name: 'Solflare', ids: ['bhhhlbepdkbapadjdnnojkbgioiodbic'], match: /\bsolflare\b/iu },
  { name: 'Backpack', ids: ['aflkmfhebedbjioipglgcbcmnbpgliof'], match: /\bbackpack\b/iu },
  { name: 'Ledger Extension', ids: [], match: /\bledger live\b/iu },
];

export const DESKTOP_WALLETS = [
  { name: 'Electrum', win: ['{appData}/Electrum'], mac: ['{home}/.electrum'], linux: ['{home}/.electrum'] },
  { name: 'Sparrow', win: ['{appData}/Sparrow'], mac: ['{home}/.sparrow'], linux: ['{home}/.sparrow', '{xdgConfig}/Sparrow'] },
  { name: 'Exodus', win: ['{appData}/Exodus'], mac: ['{appSupport}/Exodus'], linux: ['{xdgConfig}/Exodus'] },
  { name: 'Atomic Wallet', win: ['{appData}/atomic'], mac: ['{appSupport}/atomic'], linux: ['{xdgConfig}/atomic'] },
  { name: 'Ledger Live', win: ['{appData}/Ledger Live'], mac: ['{appSupport}/Ledger Live'], linux: ['{xdgConfig}/Ledger Live'] },
  { name: 'Trezor Suite', win: ['{appData}/@trezor/suite-desktop'], mac: ['{appSupport}/@trezor/suite-desktop'], linux: ['{xdgConfig}/@trezor/suite-desktop'] },
  { name: 'Wasabi', win: ['{appData}/WalletWasabi/Client'], mac: ['{home}/.walletwasabi/client'], linux: ['{home}/.walletwasabi/client'] },
  { name: 'Bitcoin Core', win: ['{localAppData}/Bitcoin', '{appData}/Bitcoin'], mac: ['{appSupport}/Bitcoin'], linux: ['{home}/.bitcoin'] },
  { name: 'Litecoin Core', win: ['{appData}/Litecoin'], mac: ['{appSupport}/Litecoin'], linux: ['{home}/.litecoin'] },
  { name: 'Monero GUI', win: ['{home}/Documents/Monero/wallets'], mac: ['{home}/Monero/wallets'], linux: ['{home}/Monero/wallets'] },
  { name: 'Feather', win: ['{appData}/feather'], mac: ['{home}/.feather'], linux: ['{home}/.feather'] },
  { name: 'Geth keystore', win: ['{appData}/Ethereum/keystore'], mac: ['{appSupport}/Ethereum/keystore'], linux: ['{home}/.ethereum/keystore'] },
  { name: 'Foundry keystore', win: ['{home}/.foundry/keystores'], mac: ['{home}/.foundry/keystores'], linux: ['{home}/.foundry/keystores'] },
  { name: 'Solana CLI keypair', win: ['{home}/.config/solana'], mac: ['{home}/.config/solana'], linux: ['{home}/.config/solana'] },
];

/** USB vendor/product IDs of hardware wallets (presence only). */
export const HARDWARE_WALLETS = [
  { name: 'Ledger', vid: '2c97' },
  { name: 'Trezor', vid: '534c', pids: ['0001'] },
  { name: 'Trezor', vid: '1209', pids: ['53c0', '53c1'] },
  { name: 'Coldcard', vid: 'd13e', pids: ['cc10'] },
  { name: 'BitBox02', vid: '03eb', pids: ['2403'] },
  { name: 'Keystone', vid: '1209', pids: ['3001'] },
];
