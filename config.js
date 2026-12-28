/* ============================================================================
   НАСТРОЙКИ ПОДКЛЮЧЕНИЯ (config.js)
   ============================================================================
   БЕЗОПАСНОСТЬ:
   - Здесь находится ТОЛЬКО публичный идентификатор веб-приложения Firebase
     отдельного проекта `natali-dashboard-2027` (тариф Spark — 0 ₽).
   - Здесь НЕТ личных цифр, НЕТ email/UID владельца, НЕТ ссылки на Google
     Таблицу и НЕТ секретных ключей Oura Ring.
   - Доступ к данным защищён серверными правилами Firebase Security Rules:
     чтение и запись разрешены исключительно одному аккаунту владельца.
   ============================================================================ */

window.NATALI_CONFIG = {
  // 1. FIREBASE (отдельный проект natali-dashboard-2027, тариф Spark Free)
  firebase: {
    apiKey: 'AIzaSyBBZsbrfDIrrQp9dmjFXV93_qNvjaCUobQ',
    authDomain: 'natali-dashboard-2027.firebaseapp.com',
    projectId: 'natali-dashboard-2027',
    storageBucket: 'natali-dashboard-2027.firebasestorage.app',
    messagingSenderId: '33228518771',
    appId: '1:33228518771:web:b6d4d5e3fbbfd90a154106'
  },

  // 2. GOOGLE SHEETS (ID закрытой таблицы хранится только в зашифрованном документе владельца в Firestore)
  googleSheets: {
    spreadsheetId: '',
    sheets: {
      debts: 'Долги',
      ledger: 'Доходы и расходы',
      game: 'Игра +10% к доходу'
    }
  },

  // 3. OURA RING (URL прокси хранится в документе владельца в Firestore; авторизация идёт по Firebase ID Token без постоянных ключей в браузере)
  oura: {
    proxyUrl: ''
  },

  // Строго false — работаем без платного тарифа Blaze (сжатые фото синхронизируются внутри бесплатного лимита Firestore 1 ГБ)
  useFirebaseStorage: false
};
