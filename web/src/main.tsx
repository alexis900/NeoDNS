import { createRoot } from 'react-dom/client';
import { App } from './App.js';
import { httpClient } from './api/http.js';
import '../vendor/neoui/packages/tokens/src/tokens.css';
import '../vendor/neoui/packages/react/src/styles.css';
import './styles.css';

const container = document.getElementById('root');
if (!container) throw new Error('Missing #root');
createRoot(container).render(<App client={httpClient} />);
