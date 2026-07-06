from burp.api.montoya import BurpExtension
from burp.api.montoya.http import HttpHandler
from burp.api.montoya.ui import UserInterface
from burp.api.montoya.ui.contextmenu import ContextMenuProvider, ContextMenuItemAction
from javax.swing import JPanel, JScrollPane, JTable, JSplitPane, JTextArea, JMenuItem
from javax.swing.table import DefaultTableModel, DefaultTableCellRenderer
from java.awt import BorderLayout, Color
from java.util import ArrayList
import math

class SQLRenderer(DefaultTableCellRenderer):
    def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, column):
        cell = DefaultTableCellRenderer.getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, column)
        model = table.getModel()
        is_sql = model.getValueAt(row, 3)
        if is_sql == "SQL Injection DETECTED":
            cell.setBackground(Color.RED)
            cell.setForeground(Color.WHITE)
        else:
            if isSelected:
                cell.setBackground(table.getSelectionBackground())
                cell.setForeground(table.getSelectionForeground())
            else:
                cell.setBackground(Color.WHITE)
                cell.setForeground(Color.BLACK)
        return cell

class BurpExtender(BurpExtension, HttpHandler, ContextMenuProvider):
    def initialize(self, api):
        print("""
==================================================
           FULL FEATURE BURP EXTENSION            
                Author: sdev                      
  Supported: Ubuntu | Termux | Linux & Debian OS  
==================================================
""")
        self.api = api
        self.api.extension().setName("FullFeatureExtension")
        self.api.http().registerHttpHandler(self)
        self.api.userInterface().registerContextMenuProvider(self)
        
        self.vocab = ["select", "union", "insert", "update", "delete", "drop", "where", "or", "and", "from", "sleep", "benchmark", "extractvalue"]
        self.weights = [2.5, 3.1, 1.2, 1.1, 1.5, 2.0, 0.8, 1.4, 0.5, 0.9, 2.8, 3.0, 3.5]
        self.bias = -2.0
        
        self.panel = JPanel(BorderLayout())
        self.columns = ["Method", "URL", "Status Code", "AI Analysis"]
        self.table_model = DefaultTableModel(self.columns, 0)
        self.table = JTable(self.table_model)
        self.scroll_pane = JScrollPane(self.table)
        
        renderer = SQLRenderer()
        self.table.setDefaultRenderer(object, renderer)
        
        self.request_viewer = JTextArea()
        self.response_viewer = JTextArea()
        self.req_scroll = JScrollPane(self.request_viewer)
        self.res_scroll = JScrollPane(self.response_viewer)
        
        self.split_pane_io = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, self.req_scroll, self.res_scroll)
        self.split_pane_io.setResizeWeight(0.5)
        
        self.main_split = JSplitPane(JSplitPane.VERTICAL_SPLIT, self.scroll_pane, self.split_pane_io)
        self.main_split.setResizeWeight(0.4)
        
        self.panel.add(self.main_split, BorderLayout.CENTER)
        self.api.userInterface().registerSuiteTab("Custom Tools", self.panel)

    def predict_sql(self, text):
        if not text:
            return 0.0
        text = text.lower()
        score = self.bias
        for i, word in enumerate(self.vocab):
            if word in text:
                score += self.weights[i]
        try:
            proba = 1.0 / (1.0 + math.exp(-score))
        except OverflowError:
            proba = 0.0 if score < 0 else 1.0
        return proba

    def handleHttpRequestReceived(self, requestToBeProcessed):
        return HttpHandler.handleHttpRequestReceived(requestToBeProcessed)

    def handleHttpResponseReceived(self, responseToBeProcessed):
        request = responseToBeProcessed.initiatingRequest()
        method = request.method() if request else "UNKNOWN"
        url = str(request.url()) if request else "UNKNOWN"
        status = responseToBeProcessed.statusCode()
        
        ai_tag = "Safe"
        if request:
            payload = str(request.query()) + " " + str(request.bodyToString())
            proba = self.predict_sql(payload)
            if proba > 0.75:
                ai_tag = "SQL Injection DETECTED"
                
        self.table_model.addRow([str(method), url, str(status), ai_tag])
        return HttpHandler.handleHttpResponseReceived(responseToBeProcessed)

    def provideMenuItems(self, contextMenuEvent):
        menu_items = ArrayList()
        
        class CustomAction(ContextMenuItemAction):
            def __init__(self, api, event):
                self.api = api
                self.event = event
            def actionPerformed(self, actionEvent):
                invocation = self.event.messageEditorHttpRequestResponse()
                if invocation:
                    req = invocation.request()
                    print("Action triggered for URL: " + str(req.url()))

        item = JMenuItem("Send to Custom Tool")
        item.addActionListener(CustomAction(self.api, contextMenuEvent))
        menu_items.add(item)
        return menu_items
